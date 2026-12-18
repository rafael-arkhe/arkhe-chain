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
    signature::{hazmat::PrehashVerifier as _, Verifier as _},
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::{
    pkcs1::DecodeRsaPublicKey, traits::PublicKeyParts as _, Pkcs1v15Sign, Pss, RsaPublicKey,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{
    crl::CertificateList,
    ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages},
    Certificate,
};

const MAX_RFC3161_DER_BYTES: usize = 256 * 1024;
const MAX_CERT_CHAIN_LEN: usize = 8;
const MAX_CMS_CRLS: usize = 16;
const MIN_RSA_MODULUS_BITS: usize = 2048;

/// OID 2.16.840.1.101.3.4.2.1 (id-sha256)
pub const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// OID 2.16.840.1.101.3.4.2.2 (id-sha384)
pub const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
/// OID 2.16.840.1.101.3.4.2.3 (id-sha512)
pub const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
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
/// OID 1.3.132.0.34 (secp384r1)
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
const OID_ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// OID 1.2.840.10045.4.3.3 (ecdsa-with-SHA384)
const OID_ECDSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// OID 1.2.840.10045.4.3.4 (ecdsa-with-SHA512)
const OID_ECDSA_WITH_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
/// OID 1.2.840.113549.1.1.1 (rsaEncryption)
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// OID 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
const OID_SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// OID 1.2.840.113549.1.1.12 (sha384WithRSAEncryption)
const OID_SHA384_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
/// OID 1.2.840.113549.1.1.13 (sha512WithRSAEncryption)
const OID_SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
/// OID 1.2.840.113549.1.1.10 (id-RSASSA-PSS)
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
/// OID 1.2.840.113549.1.1.8 (id-mgf1)
const OID_MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
/// OID 1.3.101.112 (id-Ed25519)
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// OID 2.5.29.14 (id-ce-subjectKeyIdentifier)
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
/// OID 2.5.29.19 (id-ce-basicConstraints)
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// OID 2.5.29.15 (id-ce-keyUsage)
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// OID 2.5.29.31 (id-ce-cRLDistributionPoints)
const OID_CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
/// OID 1.3.6.1.5.5.7.1.1 (id-pe-authorityInfoAccess)
const OID_AUTHORITY_INFO_ACCESS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
/// OID 1.3.6.1.5.5.7.48.1 (id-ad-ocsp)
const OID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
/// OID 2.5.29.37 (id-ce-extKeyUsage)
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// OID 1.3.6.1.5.5.7.3.8 (id-kp-timeStamping)
pub const OID_KP_TIMESTAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// OID 1.3.6.1.5.5.7.3.9 (id-kp-OCSPSigning)
pub const OID_KP_OCSP_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.9");
/// OID 1.3.6.1.5.5.7.48.1.1 (id-pkix-ocsp-basic)
pub const OID_PKIX_OCSP_BASIC: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
/// OID 1.3.14.3.2.26 (id-sha1)
const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
/// OID 1.3.6.1.4.1.99999.1 (Arkhe default TSA policy OID)
const OID_ARKHE_TSA_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1");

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
    if !tail.is_empty()
        && (!tail.starts_with('.') || !tail[1..].bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("invalid fractional seconds in GeneralizedTime".into());
    }
    let year: i64 = core[0..4].parse().map_err(|_| "invalid year".to_string())?;
    let month: u32 = core[4..6]
        .parse()
        .map_err(|_| "invalid month".to_string())?;
    let day: u32 = core[6..8].parse().map_err(|_| "invalid day".to_string())?;
    let hour: u64 = core[8..10]
        .parse()
        .map_err(|_| "invalid hour".to_string())?;
    let minute: u64 = core[10..12]
        .parse()
        .map_err(|_| "invalid minute".to_string())?;
    let second: u64 = core[12..14]
        .parse()
        .map_err(|_| "invalid second".to_string())?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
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
pub fn build_timestamp_req_der(
    message_imprint: &[u8; 32],
    nonce: Option<u64>,
) -> Result<Vec<u8>, String> {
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
        return Err(format!(
            "RFC 3161 TSA rejected request with PKIStatus={status}"
        ));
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmsDigestAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl CmsDigestAlg {
    fn from_oid(oid: ObjectIdentifier) -> Result<Self, String> {
        if oid == OID_SHA256 {
            Ok(Self::Sha256)
        } else if oid == OID_SHA384 {
            Ok(Self::Sha384)
        } else if oid == OID_SHA512 {
            Ok(Self::Sha512)
        } else {
            Err(format!("unsupported digest algorithm OID {oid}"))
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn default_salt_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

fn parse_der_nonneg_usize(bytes: &[u8]) -> Result<usize, String> {
    if bytes.is_empty() || (bytes[0] & 0x80) != 0 {
        return Err("negative or empty DER integer".into());
    }
    let mut val = 0usize;
    for &b in bytes {
        val = val
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| "DER integer overflow".to_string())?;
    }
    Ok(val)
}

fn parse_rsassa_pss_params(params_der: Option<&[u8]>) -> Result<(CmsDigestAlg, usize), String> {
    let raw = params_der.ok_or_else(|| {
        "RSASSA-PSS parameters required (SHA-1 default is not permitted)".to_string()
    })?;
    let seq = expect_tag(raw, 0x30, "RSASSA-PSS-params")?;
    if !seq.rest.is_empty() {
        return Err("trailing bytes after RSASSA-PSS-params".into());
    }
    let mut cursor = seq.value;
    let mut hash_alg: Option<CmsDigestAlg> = None;
    let mut mgf_hash_alg: Option<CmsDigestAlg> = None;
    let mut salt_len: Option<usize> = None;

    while !cursor.is_empty() {
        let field = parse_tlv(cursor)?;
        match field.tag {
            0xA0 => {
                let alg_seq = expect_tag(field.value, 0x30, "RSASSA-PSS.hashAlgorithm")?;
                let oid_tlv = expect_tag(alg_seq.value, 0x06, "RSASSA-PSS.hashAlgorithm.oid")?;
                let oid = ObjectIdentifier::from_der(oid_tlv.raw)
                    .map_err(|_| "invalid RSASSA-PSS hashAlgorithm OID")?;
                hash_alg = Some(CmsDigestAlg::from_oid(oid)?);
            }
            0xA1 => {
                let mgf_seq = expect_tag(field.value, 0x30, "RSASSA-PSS.maskGenAlgorithm")?;
                let mgf_oid_tlv =
                    expect_tag(mgf_seq.value, 0x06, "RSASSA-PSS.maskGenAlgorithm.oid")?;
                let mgf_oid = ObjectIdentifier::from_der(mgf_oid_tlv.raw)
                    .map_err(|_| "invalid RSASSA-PSS maskGenAlgorithm OID")?;
                if mgf_oid != OID_MGF1 {
                    return Err("unsupported RSASSA-PSS maskGenAlgorithm (expected MGF1)".into());
                }
                let inner_alg = expect_tag(mgf_oid_tlv.rest, 0x30, "MGF1.hashAlgorithm")?;
                let inner_oid_tlv = expect_tag(inner_alg.value, 0x06, "MGF1.hashAlgorithm.oid")?;
                let inner_oid = ObjectIdentifier::from_der(inner_oid_tlv.raw)
                    .map_err(|_| "invalid MGF1 hashAlgorithm OID")?;
                mgf_hash_alg = Some(CmsDigestAlg::from_oid(inner_oid)?);
            }
            0xA2 => {
                let int_tlv = expect_tag(field.value, 0x02, "RSASSA-PSS.saltLength")?;
                salt_len = Some(parse_der_nonneg_usize(int_tlv.value)?);
            }
            0xA3 => {
                let int_tlv = expect_tag(field.value, 0x02, "RSASSA-PSS.trailerField")?;
                if parse_der_nonneg_usize(int_tlv.value)? != 1 {
                    return Err("unsupported RSASSA-PSS trailerField (expected 1)".into());
                }
            }
            other => {
                return Err(format!("unexpected tag 0x{other:02x} in RSASSA-PSS-params"));
            }
        }
        cursor = field.rest;
    }

    let hash = hash_alg.ok_or_else(|| {
        "RSASSA-PSS-params missing hashAlgorithm (SHA-1 default is not permitted)".to_string()
    })?;
    if let Some(mgf_hash) = mgf_hash_alg {
        if mgf_hash != hash {
            return Err("RSASSA-PSS MGF1 hashAlgorithm does not match hashAlgorithm".into());
        }
    }
    let resolved_salt_len = salt_len.unwrap_or_else(|| hash.default_salt_len());
    Ok((hash, resolved_salt_len))
}

fn parse_rsa_public_key_from_spki(
    spki: SubjectPublicKeyInfoRef<'_>,
) -> Result<RsaPublicKey, String> {
    if spki.algorithm.oid != OID_RSA_ENCRYPTION && spki.algorithm.oid != OID_RSASSA_PSS {
        return Err("signer SPKI is not RSA".into());
    }
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "malformed RSA public key bitstring".to_string())?;
    let rsa_pub = RsaPublicKey::from_pkcs1_der(key_bytes)
        .map_err(|_| "invalid RSA PKCS#1 public key in SPKI".to_string())?;
    if rsa_pub.size() * 8 < MIN_RSA_MODULUS_BITS {
        return Err(format!(
            "RSA public key modulus too small ({} bits, minimum {MIN_RSA_MODULUS_BITS})",
            rsa_pub.size() * 8
        ));
    }
    Ok(rsa_pub)
}

fn verify_rsa_pkcs1v15(
    spki: SubjectPublicKeyInfoRef<'_>,
    digest_alg: CmsDigestAlg,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    let rsa_pub = parse_rsa_public_key_from_spki(spki)?;
    let digest = digest_alg.digest(message);
    let scheme = match digest_alg {
        CmsDigestAlg::Sha256 => Pkcs1v15Sign::new::<Sha256>(),
        CmsDigestAlg::Sha384 => Pkcs1v15Sign::new::<Sha384>(),
        CmsDigestAlg::Sha512 => Pkcs1v15Sign::new::<Sha512>(),
    };
    rsa_pub
        .verify(scheme, &digest, signature_bytes)
        .map_err(|_| "RSA PKCS#1 v1.5 signature verification failed".to_string())
}

fn verify_rsa_pss(
    spki: SubjectPublicKeyInfoRef<'_>,
    params_der: Option<&[u8]>,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    let rsa_pub = parse_rsa_public_key_from_spki(spki)?;
    let (digest_alg, salt_len) = parse_rsassa_pss_params(params_der)?;
    let digest = digest_alg.digest(message);
    let result = match digest_alg {
        CmsDigestAlg::Sha256 => rsa_pub.verify(
            Pss::new_with_salt::<Sha256>(salt_len),
            &digest,
            signature_bytes,
        ),
        CmsDigestAlg::Sha384 => rsa_pub.verify(
            Pss::new_with_salt::<Sha384>(salt_len),
            &digest,
            signature_bytes,
        ),
        CmsDigestAlg::Sha512 => rsa_pub.verify(
            Pss::new_with_salt::<Sha512>(salt_len),
            &digest,
            signature_bytes,
        ),
    };
    result.map_err(|_| "RSA-PSS signature verification failed".to_string())
}

fn verify_ecdsa_with_spki(
    spki: SubjectPublicKeyInfoRef<'_>,
    digest_alg: CmsDigestAlg,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
        return Err("signer SPKI is not EC for ECDSA signature".into());
    }
    let curve_oid: ObjectIdentifier = spki
        .algorithm
        .parameters
        .ok_or_else(|| "EC SPKI missing curve parameter".to_string())?
        .decode_as()
        .map_err(|_| "invalid EC curve OID".to_string())?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "malformed EC public key bitstring".to_string())?;
    if curve_oid == OID_SECP256R1 {
        let vk = P256VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "invalid P-256 public key".to_string())?;
        let sig = P256Signature::from_der(signature_bytes)
            .or_else(|_| P256Signature::from_slice(signature_bytes))
            .map_err(|_| "malformed P-256 ECDSA signature".to_string())?;
        match digest_alg {
            CmsDigestAlg::Sha256 => vk
                .verify(message, &sig)
                .map_err(|_| "ECDSA P-256 signature verification failed".to_string()),
            CmsDigestAlg::Sha384 | CmsDigestAlg::Sha512 => {
                let digest = digest_alg.digest(message);
                vk.verify_prehash(&digest, &sig)
                    .map_err(|_| "ECDSA P-256 signature verification failed".to_string())
            }
        }
    } else if curve_oid == OID_SECP384R1 {
        let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "invalid P-384 public key".to_string())?;
        let sig = P384Signature::from_der(signature_bytes)
            .or_else(|_| P384Signature::from_slice(signature_bytes))
            .map_err(|_| "malformed P-384 ECDSA signature".to_string())?;
        match digest_alg {
            CmsDigestAlg::Sha384 => vk
                .verify(message, &sig)
                .map_err(|_| "ECDSA P-384 signature verification failed".to_string()),
            CmsDigestAlg::Sha256 | CmsDigestAlg::Sha512 => {
                let digest = digest_alg.digest(message);
                vk.verify_prehash(&digest, &sig)
                    .map_err(|_| "ECDSA P-384 signature verification failed".to_string())
            }
        }
    } else {
        Err(format!("unsupported EC curve OID {curve_oid}"))
    }
}

fn verify_sig_with_spki(
    sig_alg_oid: ObjectIdentifier,
    sig_alg_params: Option<&[u8]>,
    cms_digest_alg: Option<CmsDigestAlg>,
    spki: SubjectPublicKeyInfoRef<'_>,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    if sig_alg_oid == OID_ECDSA_WITH_SHA256 {
        verify_ecdsa_with_spki(spki, CmsDigestAlg::Sha256, message, signature_bytes)
    } else if sig_alg_oid == OID_ECDSA_WITH_SHA384 {
        verify_ecdsa_with_spki(spki, CmsDigestAlg::Sha384, message, signature_bytes)
    } else if sig_alg_oid == OID_ECDSA_WITH_SHA512 {
        verify_ecdsa_with_spki(spki, CmsDigestAlg::Sha512, message, signature_bytes)
    } else if sig_alg_oid == OID_EC_PUBLIC_KEY {
        let digest_alg = cms_digest_alg
            .ok_or_else(|| "ECDSA signatureAlgorithm requires CMS digestAlgorithm".to_string())?;
        verify_ecdsa_with_spki(spki, digest_alg, message, signature_bytes)
    } else if sig_alg_oid == OID_SHA256_WITH_RSA {
        verify_rsa_pkcs1v15(spki, CmsDigestAlg::Sha256, message, signature_bytes)
    } else if sig_alg_oid == OID_SHA384_WITH_RSA {
        verify_rsa_pkcs1v15(spki, CmsDigestAlg::Sha384, message, signature_bytes)
    } else if sig_alg_oid == OID_SHA512_WITH_RSA {
        verify_rsa_pkcs1v15(spki, CmsDigestAlg::Sha512, message, signature_bytes)
    } else if sig_alg_oid == OID_RSA_ENCRYPTION {
        let digest_alg = cms_digest_alg.ok_or_else(|| {
            "rsaEncryption signatureAlgorithm requires CMS digestAlgorithm".to_string()
        })?;
        verify_rsa_pkcs1v15(spki, digest_alg, message, signature_bytes)
    } else if sig_alg_oid == OID_RSASSA_PSS {
        verify_rsa_pss(spki, sig_alg_params, message, signature_bytes)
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
        let sig_params_der = child
            .signature_algorithm
            .parameters
            .as_ref()
            .map(|p| p.to_der())
            .transpose()
            .map_err(|_| {
                "failed to encode certificate signatureAlgorithm parameters".to_string()
            })?;
        verify_sig_with_spki(
            child.signature_algorithm.oid,
            sig_params_der.as_deref(),
            None,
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
pub fn extract_rfc3161_cms_tst_info(token_der: &[u8]) -> Result<([u8; 32], u64, Vec<u8>), String> {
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

fn match_signer_cert_index(sid: Tlv<'_>, certs: &[Certificate]) -> Result<usize, String> {
    match sid.tag {
        // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
        0x30 => {
            let issuer_tlv = expect_tag(sid.value, 0x30, "SignerInfo.sid.issuer")?;
            let serial_tlv = expect_tag(issuer_tlv.rest, 0x02, "SignerInfo.sid.serialNumber")?;
            if !serial_tlv.rest.is_empty() {
                return Err("trailing bytes in SignerInfo.sid IssuerAndSerialNumber".into());
            }
            for (idx, cert) in certs.iter().enumerate() {
                let cert_issuer_der = cert
                    .tbs_certificate
                    .issuer
                    .to_der()
                    .map_err(|_| "failed to encode certificate issuer".to_string())?;
                let cert_serial_der = cert
                    .tbs_certificate
                    .serial_number
                    .to_der()
                    .map_err(|_| "failed to encode certificate serialNumber".to_string())?;
                if cert_issuer_der == issuer_tlv.raw && cert_serial_der == serial_tlv.raw {
                    return Ok(idx);
                }
            }
            Err(
                "SignerInfo.sid (IssuerAndSerialNumber) does not match any embedded CMS certificate"
                    .into(),
            )
        }
        // subjectKeyIdentifier [0] IMPLICIT SubjectKeyIdentifier (OCTET STRING value)
        0x80 => {
            if sid.value.is_empty() {
                return Err("empty SignerInfo.sid SubjectKeyIdentifier".into());
            }
            for (idx, cert) in certs.iter().enumerate() {
                let Some(exts) = &cert.tbs_certificate.extensions else {
                    continue;
                };
                for ext in exts.iter() {
                    if ext.extn_id == OID_SUBJECT_KEY_IDENTIFIER {
                        if let Ok(ski_tlv) =
                            expect_tag(ext.extn_value.as_bytes(), 0x04, "SubjectKeyIdentifier")
                        {
                            if ski_tlv.value == sid.value {
                                return Ok(idx);
                            }
                        }
                    }
                }
            }
            Err(
                "SignerInfo.sid (SubjectKeyIdentifier) does not match any embedded CMS certificate"
                    .into(),
            )
        }
        other => Err(format!(
            "unsupported SignerInfo.sid tag 0x{other:02x} (expected 0x30 or 0x80)"
        )),
    }
}

fn build_ordered_cert_chain(leaf_idx: usize, certs: &[Certificate]) -> Vec<Certificate> {
    let mut chain = Vec::with_capacity(certs.len());
    let mut used = vec![false; certs.len()];
    chain.push(certs[leaf_idx].clone());
    used[leaf_idx] = true;

    while chain.len() < MAX_CERT_CHAIN_LEN {
        let current = chain.last().expect("non-empty chain");
        if current.tbs_certificate.issuer == current.tbs_certificate.subject {
            break;
        }
        let next = certs.iter().enumerate().find(|(i, c)| {
            !used[*i] && c.tbs_certificate.subject == current.tbs_certificate.issuer
        });
        match next {
            Some((idx, cert)) => {
                used[idx] = true;
                chain.push(cert.clone());
            }
            None => break,
        }
    }
    chain
}

fn verify_tsa_leaf_eku(leaf: &Certificate) -> Result<(), String> {
    let exts = leaf.tbs_certificate.extensions.as_ref().ok_or_else(|| {
        "TSA leaf certificate missing required id-kp-timeStamping EKU (no extensions)".to_string()
    })?;
    for ext in exts.iter() {
        if ext.extn_id == OID_EXT_KEY_USAGE {
            let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|_| {
                "malformed ExtendedKeyUsage extension on TSA leaf certificate".to_string()
            })?;
            if eku.0.contains(&OID_KP_TIMESTAMPING) {
                return Ok(());
            }
            return Err(
                "TSA leaf certificate ExtendedKeyUsage does not contain id-kp-timeStamping".into(),
            );
        }
    }
    Err("TSA leaf certificate missing required id-kp-timeStamping EKU".into())
}

fn verify_cms_crls(
    crls: &[CertificateList],
    chain: &[Certificate],
    pinned_root_certs_der: &[Vec<u8>],
    gen_time: u64,
) -> Result<(), String> {
    if crls.is_empty() {
        return Ok(());
    }
    let mut all_issuers: Vec<Certificate> = chain.to_vec();
    for root_der in pinned_root_certs_der {
        if let Ok(root) = Certificate::from_der(root_der) {
            all_issuers.push(root);
        }
    }

    for crl in crls {
        // Verify CRL signature if its issuing CA is present in the chain or pinned roots.
        if let Some(issuer_cert) = all_issuers
            .iter()
            .find(|c| c.tbs_certificate.subject == crl.tbs_cert_list.issuer)
        {
            let tbs_der = crl
                .tbs_cert_list
                .to_der()
                .map_err(|_| "failed to encode CMS CRL tbsCertList".to_string())?;
            let sig_bytes = crl
                .signature
                .as_bytes()
                .ok_or_else(|| "malformed CMS CRL signature bitstring".to_string())?;
            let sig_params_der = crl
                .signature_algorithm
                .parameters
                .as_ref()
                .map(|p| p.to_der())
                .transpose()
                .map_err(|_| {
                    "failed to encode CMS CRL signatureAlgorithm parameters".to_string()
                })?;
            verify_sig_with_spki(
                crl.signature_algorithm.oid,
                sig_params_der.as_deref(),
                None,
                issuer_cert
                    .tbs_certificate
                    .subject_public_key_info
                    .owned_to_ref(),
                &tbs_der,
                sig_bytes,
            )
            .map_err(|e| format!("embedded CMS CRL signature verification failed: {e}"))?;
        }

        let Some(revoked_entries) = &crl.tbs_cert_list.revoked_certificates else {
            continue;
        };
        for cert in chain {
            if cert.tbs_certificate.issuer != crl.tbs_cert_list.issuer {
                continue;
            }
            for entry in revoked_entries {
                if entry.serial_number == cert.tbs_certificate.serial_number {
                    let revoked_at = entry.revocation_date.to_unix_duration().as_secs();
                    if revoked_at <= gen_time {
                        return Err(format!(
                            "TSA certificate revoked in embedded CMS CRL at {revoked_at} (TSTInfo.genTime={gen_time})"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Offline verification of a DER-encoded RFC 3161 CMS `TimeStampToken`
/// (`ContentInfo` wrapping `SignedData` wrapping `TSTInfo`) against an expected
/// SHA-256 `message_imprint` and pinned TSA X.509 root certificate(s).
pub fn verify_rfc3161_cms_token(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    pinned_root_certs_der: &[Vec<u8>],
) -> Result<VerifiedRfc3161Token, String> {
    verify_rfc3161_cms_token_with_crls(token_der, expected_imprint, pinned_root_certs_der, &[])
}

/// Offline verification of a DER-encoded RFC 3161 CMS `TimeStampToken` with optional
/// external DER-encoded CRLs evaluated alongside any CRLs embedded in `SignedData.crls`.
pub fn verify_rfc3161_cms_token_with_crls(
    token_der: &[u8],
    expected_imprint: &[u8; 32],
    pinned_root_certs_der: &[Vec<u8>],
    extra_crls_der: &[Vec<u8>],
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
    let mut crls = Vec::new();
    if !cursor.is_empty() && cursor[0] == 0xA1 {
        let crls_tlv = parse_tlv(cursor)?;
        let mut crl_cursor = crls_tlv.value;
        while !crl_cursor.is_empty() {
            if crls.len() >= MAX_CMS_CRLS {
                return Err("CMS SignedData CRL set exceeds bounds".into());
            }
            let one = parse_tlv(crl_cursor)?;
            if one.tag == 0x30 {
                let crl = CertificateList::from_der(one.raw)
                    .map_err(|_| "malformed X.509 CRL inside CMS SignedData".to_string())?;
                crls.push(crl);
            }
            crl_cursor = one.rest;
        }
        cursor = crls_tlv.rest;
    }
    for extra_crl_der in extra_crls_der {
        if crls.len() >= MAX_CMS_CRLS {
            return Err("CMS SignedData CRL set exceeds bounds".into());
        }
        let crl = CertificateList::from_der(extra_crl_der)
            .map_err(|_| "malformed extra X.509 CRL DER".to_string())?;
        crls.push(crl);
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
    let cms_digest_alg = CmsDigestAlg::from_oid(digest_oid).map_err(|_| {
        format!(
            "RFC 3161 SignerInfo digestAlgorithm must be SHA-256, SHA-384, or SHA-512 (got {digest_oid})"
        )
    })?;

    let mut si_cursor = digest_alg.rest;
    let signed_payload: Vec<u8> = if !si_cursor.is_empty() && si_cursor[0] == 0xA0 {
        let attrs_tlv = parse_tlv(si_cursor)?;
        si_cursor = attrs_tlv.rest;

        // Verify required CMS signedAttrs: contentType == id-ct-TSTInfo and messageDigest == H(tst_info_der)
        let expected_econtent_digest = cms_digest_alg.digest(tst_info_der);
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
    let sig_alg_params = if sig_alg_oid_tlv.rest.is_empty() {
        None
    } else {
        Some(sig_alg_oid_tlv.rest)
    };
    let sig_oct = expect_tag(sig_alg_seq.rest, 0x04, "SignerInfo.signature")?;

    // Match SignerInfo.sid against the embedded certificate set and build the ordered chain.
    let leaf_idx = match_signer_cert_index(sid, &certs)?;
    let ordered_chain = build_ordered_cert_chain(leaf_idx, &certs);
    let leaf = &ordered_chain[0];

    // RFC 3161 §2.3: TSA leaf certificate must carry the id-kp-timeStamping EKU.
    verify_tsa_leaf_eku(leaf)?;

    // Verify X.509 certificate chain against pinned roots at deterministic TSTInfo.genTime.
    verify_x509_chain(&ordered_chain, pinned_root_certs_der, gen_time)?;

    // Verify embedded CMS CRLs and reject if any chain certificate was revoked at or before genTime.
    verify_cms_crls(&crls, &ordered_chain, pinned_root_certs_der, gen_time)?;

    // Verify CMS signature using matched leaf TSA certificate's SPKI.
    verify_sig_with_spki(
        sig_alg_oid,
        sig_alg_params,
        Some(cms_digest_alg),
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

/// Embed one or more DER-encoded X.509 CRLs into a CMS `TimeStampToken`'s
/// `SignedData.crls` (`[1] IMPLICIT RevocationInfoChoices`) without altering the
/// signed `encapContentInfo` or `signerInfos`.
pub fn embed_crls_in_cms_token(token_der: &[u8], crls_der: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    if crls_der.is_empty() {
        return Ok(token_der.to_vec());
    }
    if token_der.is_empty() || token_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("RFC 3161 CMS token outside size bounds".into());
    }
    let ci = expect_tag(token_der, 0x30, "CMS ContentInfo")?;
    let ct_tlv = expect_tag(ci.value, 0x06, "ContentInfo.contentType")?;
    let content_ctx = expect_tag(ct_tlv.rest, 0xA0, "ContentInfo.content [0]")?;
    let sd = expect_tag(content_ctx.value, 0x30, "CMS SignedData")?;
    let sd_version = expect_tag(sd.value, 0x02, "SignedData.version")?;
    let digest_algs = expect_tag(sd_version.rest, 0x31, "SignedData.digestAlgorithms")?;
    let eci = expect_tag(digest_algs.rest, 0x30, "SignedData.encapContentInfo")?;

    let mut cursor = eci.rest;
    let certs_raw = if !cursor.is_empty() && cursor[0] == 0xA0 {
        let certs_tlv = parse_tlv(cursor)?;
        cursor = certs_tlv.rest;
        Some(certs_tlv.raw)
    } else {
        None
    };
    let mut crls_inner = Vec::new();
    if !cursor.is_empty() && cursor[0] == 0xA1 {
        let existing_crls = parse_tlv(cursor)?;
        crls_inner.extend_from_slice(existing_crls.value);
        cursor = existing_crls.rest;
    }
    for crl in crls_der {
        let _ =
            CertificateList::from_der(crl).map_err(|_| "malformed X.509 CRL DER".to_string())?;
        crls_inner.extend_from_slice(crl);
    }
    let signer_infos = expect_tag(cursor, 0x31, "SignedData.signerInfos")?;

    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(sd_version.raw);
    sd_body.extend_from_slice(digest_algs.raw);
    sd_body.extend_from_slice(eci.raw);
    if let Some(c) = certs_raw {
        sd_body.extend_from_slice(c);
    }
    sd_body.extend_from_slice(&encode_tlv(0xA1, &crls_inner));
    sd_body.extend_from_slice(signer_infos.raw);
    let new_sd = encode_tlv(0x30, &sd_body);

    let mut ci_body = ct_tlv.raw.to_vec();
    ci_body.extend_from_slice(&encode_tlv(0xA0, &new_sd));
    Ok(encode_tlv(0x30, &ci_body))
}

/// Extract DER-encoded X.509 certificates embedded in a CMS `TimeStampToken`.
pub fn extract_cms_certificates_der(token_der: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if token_der.is_empty() || token_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("RFC 3161 CMS token outside size bounds".into());
    }
    let ci = expect_tag(token_der, 0x30, "CMS ContentInfo")?;
    let ct_tlv = expect_tag(ci.value, 0x06, "ContentInfo.contentType")?;
    let content_ctx = expect_tag(ct_tlv.rest, 0xA0, "ContentInfo.content [0]")?;
    let sd = expect_tag(content_ctx.value, 0x30, "CMS SignedData")?;
    let sd_version = expect_tag(sd.value, 0x02, "SignedData.version")?;
    let digest_algs = expect_tag(sd_version.rest, 0x31, "SignedData.digestAlgorithms")?;
    let eci = expect_tag(digest_algs.rest, 0x30, "SignedData.encapContentInfo")?;
    let mut out = Vec::new();
    if !eci.rest.is_empty() && eci.rest[0] == 0xA0 {
        let certs_tlv = parse_tlv(eci.rest)?;
        let mut c = certs_tlv.value;
        while !c.is_empty() {
            let one = expect_tag(c, 0x30, "CMS Certificate")?;
            out.push(one.raw.to_vec());
            c = one.rest;
        }
    }
    Ok(out)
}

/// Extract HTTP/HTTPS CRL Distribution Point URLs from an X.509 certificate DER.
pub fn extract_crl_distribution_points(cert_der: &[u8]) -> Vec<String> {
    let Ok(cert) = Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for ext in exts.iter() {
        if ext.extn_id == OID_CRL_DISTRIBUTION_POINTS {
            collect_ia5_urls(ext.extn_value.as_bytes(), &mut urls);
        }
    }
    urls
}

/// Extract HTTP/HTTPS OCSP responder URLs from an X.509 certificate's AIA extension.
pub fn extract_ocsp_urls(cert_der: &[u8]) -> Vec<String> {
    let Ok(cert) = Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for ext in exts.iter() {
        if ext.extn_id == OID_AUTHORITY_INFO_ACCESS {
            if let Ok(seq) = expect_tag(ext.extn_value.as_bytes(), 0x30, "AuthorityInfoAccess") {
                let mut cursor = seq.value;
                while !cursor.is_empty() {
                    let Ok(ad) = expect_tag(cursor, 0x30, "AccessDescription") else {
                        break;
                    };
                    if let Ok(oid_tlv) = expect_tag(ad.value, 0x06, "accessMethod") {
                        if let Ok(oid) = ObjectIdentifier::from_der(oid_tlv.raw) {
                            if oid == OID_AD_OCSP {
                                if let Ok(loc) = parse_tlv(oid_tlv.rest) {
                                    if loc.tag == 0x86 {
                                        if let Ok(s) = std::str::from_utf8(loc.value) {
                                            if s.starts_with("http://") || s.starts_with("https://")
                                            {
                                                urls.push(s.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    cursor = ad.rest;
                }
            }
        }
    }
    urls
}

fn collect_ia5_urls(mut bytes: &[u8], out: &mut Vec<String>) {
    while !bytes.is_empty() {
        let Ok(tlv) = parse_tlv(bytes) else {
            break;
        };
        if tlv.tag == 0x86 {
            if let Ok(s) = std::str::from_utf8(tlv.value) {
                if s.starts_with("http://") || s.starts_with("https://") {
                    out.push(s.to_string());
                }
            }
        } else if tlv.tag & 0x20 != 0 {
            collect_ia5_urls(tlv.value, out);
        }
        bytes = tlv.rest;
    }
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

/// Build a P-256 TSA leaf X.509 v3 certificate carrying the mandatory RFC 3161
/// `id-kp-timeStamping` ExtendedKeyUsage extension (marked critical).
#[allow(clippy::too_many_arguments)]
pub fn build_p256_tsa_leaf_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &P256VerifyingKey,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    include_tsa_eku: bool,
) -> Result<Vec<u8>, String> {
    use der::asn1::{BitString, OctetString};
    use der::{Any, DateTime};
    use p256::ecdsa::signature::Signer as _;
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
        .map_err(|_| "invalid subject CN".to_string())?;
    let issuer =
        Name::from_str(&format!("CN={issuer_cn}")).map_err(|_| "invalid issuer CN".to_string())?;
    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|_| "invalid not_before".to_string())?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|_| "invalid not_after".to_string())?;
    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };
    let curve_any =
        Any::encode_from(&OID_SECP256R1).map_err(|_| "failed to encode curve OID".to_string())?;
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(curve_any),
        },
        subject_public_key: BitString::from_bytes(
            subject_verifying_key.to_sec1_point(false).as_bytes(),
        )
        .map_err(|_| "failed to encode P-256 SPKI".to_string())?,
    };
    let bc_der = BasicConstraints {
        ca: false,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|_| "failed to encode BasicConstraints".to_string())?;
    let ku_der = KeyUsage(KeyUsages::DigitalSignature.into())
        .to_der()
        .map_err(|_| "failed to encode KeyUsage".to_string())?;
    let mut extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der).map_err(|_| "octet string error".to_string())?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der).map_err(|_| "octet string error".to_string())?,
        },
    ];
    if include_tsa_eku {
        let eku_der = ExtendedKeyUsage(vec![OID_KP_TIMESTAMPING])
            .to_der()
            .map_err(|_| "failed to encode ExtendedKeyUsage".to_string())?;
        extensions.push(Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(eku_der).map_err(|_| "octet string error".to_string())?,
        });
    }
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
        .map_err(|_| "failed to encode TBS certificate".to_string())?;
    let sig: P256Signature = issuer_signing_key.sign(&tbs_der);
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.to_der().as_bytes())
            .map_err(|_| "failed to encode signature bitstring".to_string())?,
    };
    cert.to_der()
        .map_err(|_| "failed to encode X.509 certificate".to_string())
}

/// Build a deterministic P-256 TSA root CA + leaf certificate pair from 32-byte seeds
/// for offline RFC 3161 CMS verification fixtures and mock TSA servers.
/// The leaf certificate carries `id-kp-timeStamping` EKU and `SubjectKeyIdentifier`.
pub fn build_p256_tsa_chain_from_seeds(
    root_seed: &[u8; 32],
    leaf_seed: &[u8; 32],
    not_before_unix: u64,
    not_after_unix: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    build_p256_tsa_chain_with_cdp_from_seeds(
        root_seed,
        leaf_seed,
        not_before_unix,
        not_after_unix,
        None,
    )
}

/// Build a deterministic P-256 TSA root CA + leaf certificate pair with an optional
/// CRL Distribution Point URL embedded in the leaf certificate.
pub fn build_p256_tsa_chain_with_cdp_from_seeds(
    root_seed: &[u8; 32],
    leaf_seed: &[u8; 32],
    not_before_unix: u64,
    not_after_unix: u64,
    crl_dp_url: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
        root_seed,
        leaf_seed,
        not_before_unix,
        not_after_unix,
        crl_dp_url,
        None,
    )
}

/// Build a deterministic P-256 TSA root CA + leaf certificate pair with optional
/// CRL Distribution Point and AIA OCSP responder URLs embedded in the leaf certificate.
pub fn build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
    root_seed: &[u8; 32],
    leaf_seed: &[u8; 32],
    not_before_unix: u64,
    not_after_unix: u64,
    crl_dp_url: Option<&str>,
    ocsp_url: Option<&str>,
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
    let leaf_der = build_p256_tsa_leaf_cert_der_with_cdp(
        2,
        "Arkhe TSA Signer",
        "Arkhe TSA Root CA",
        not_before_unix,
        not_after_unix,
        leaf_key.verifying_key(),
        &root_key,
        true,
        crl_dp_url,
        ocsp_url,
    )?;
    Ok((root_der, leaf_der))
}

#[allow(clippy::too_many_arguments)]
fn build_p256_tsa_leaf_cert_der_with_cdp(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &P256VerifyingKey,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    include_tsa_eku: bool,
    crl_dp_url: Option<&str>,
    ocsp_url: Option<&str>,
) -> Result<Vec<u8>, String> {
    use der::asn1::{BitString, OctetString};
    use der::{Any, DateTime};
    use p256::ecdsa::signature::Signer as _;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    let subject = Name::from_str(&format!("CN={subject_cn}")).map_err(|e| e.to_string())?;
    let issuer = Name::from_str(&format!("CN={issuer_cn}")).map_err(|e| e.to_string())?;
    let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix))
        .map_err(|e| e.to_string())?;
    let na = DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix))
        .map_err(|e| e.to_string())?;
    let validity = Validity {
        not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
        not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
    };

    let curve_any = Any::encode_from(&OID_SECP256R1).map_err(|e| e.to_string())?;
    let pub_bytes = subject_verifying_key.to_sec1_point(false);
    let spki = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: OID_EC_PUBLIC_KEY,
            parameters: Some(curve_any),
        },
        subject_public_key: BitString::from_bytes(pub_bytes.as_bytes())
            .map_err(|e| e.to_string())?,
    };

    let bc_der = BasicConstraints {
        ca: false,
        path_len_constraint: None,
    }
    .to_der()
    .map_err(|e| e.to_string())?;
    let ku_der = KeyUsage(KeyUsages::DigitalSignature.into())
        .to_der()
        .map_err(|e| e.to_string())?;
    let ski_hash: [u8; 32] = Sha256::digest(pub_bytes.as_bytes()).into();
    let ski_der = encode_tlv(0x04, &ski_hash[..20]);

    let mut extensions = vec![
        Extension {
            extn_id: OID_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc_der).map_err(|e| e.to_string())?,
        },
        Extension {
            extn_id: OID_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku_der).map_err(|e| e.to_string())?,
        },
        Extension {
            extn_id: OID_SUBJECT_KEY_IDENTIFIER,
            critical: false,
            extn_value: OctetString::new(ski_der).map_err(|e| e.to_string())?,
        },
    ];
    if include_tsa_eku {
        let eku_oid_der = OID_KP_TIMESTAMPING.to_der().map_err(|e| e.to_string())?;
        let eku_der = encode_tlv(0x30, &eku_oid_der);
        extensions.push(Extension {
            extn_id: OID_EXT_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(eku_der).map_err(|e| e.to_string())?,
        });
    }
    if let Some(url) = crl_dp_url {
        // CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
        // DistributionPoint ::= SEQUENCE { distributionPoint [0] { fullName [0] { uniformResourceIdentifier [6] IA5String } } }
        let uri_tlv = encode_tlv(0x86, url.as_bytes());
        let full_name = encode_tlv(0xA0, &uri_tlv);
        let dp_name = encode_tlv(0xA0, &full_name);
        let dp = encode_tlv(0x30, &dp_name);
        let cdp_der = encode_tlv(0x30, &dp);
        extensions.push(Extension {
            extn_id: OID_CRL_DISTRIBUTION_POINTS,
            critical: false,
            extn_value: OctetString::new(cdp_der).map_err(|e| e.to_string())?,
        });
    }
    if let Some(url) = ocsp_url {
        // AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription
        // AccessDescription ::= SEQUENCE { accessMethod OID(id-ad-ocsp), accessLocation [6] IA5String }
        let mut ad_body = OID_AD_OCSP.to_der().map_err(|e| e.to_string())?;
        ad_body.extend_from_slice(&encode_tlv(0x86, url.as_bytes()));
        let ad = encode_tlv(0x30, &ad_body);
        let aia_der = encode_tlv(0x30, &ad);
        extensions.push(Extension {
            extn_id: OID_AUTHORITY_INFO_ACCESS,
            critical: false,
            extn_value: OctetString::new(aia_der).map_err(|e| e.to_string())?,
        });
    }

    let sig_alg = AlgorithmIdentifierOwned {
        oid: OID_ECDSA_WITH_SHA256,
        parameters: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).map_err(|e| e.to_string())?,
        signature: sig_alg.clone(),
        issuer,
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let tbs_der = tbs.to_der().map_err(|e| e.to_string())?;
    let sig: P256Signature = issuer_signing_key.sign(&tbs_der);
    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(sig.to_der().as_bytes()).map_err(|e| e.to_string())?,
    };
    cert.to_der().map_err(|e| e.to_string())
}

/// Build a signed X.509 v2 CRL DER using a P-256 CA seed and issuer certificate DER.
pub fn build_p256_crl_der(
    issuer_cert_der: &[u8],
    issuer_seed: &[u8; 32],
    this_update_unix: u64,
    next_update_unix: u64,
    revoked_entries: &[(u64, u64)],
) -> Result<Vec<u8>, String> {
    use p256::ecdsa::signature::Signer as _;
    let issuer_cert =
        Certificate::from_der(issuer_cert_der).map_err(|_| "invalid issuer cert DER")?;
    let issuer_key = p256::ecdsa::SigningKey::from_bytes(issuer_seed.into())
        .map_err(|_| "invalid P-256 issuer seed")?;
    let sig_alg = encode_alg_id(&OID_ECDSA_WITH_SHA256, false)?;
    let issuer_name = issuer_cert
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| e.to_string())?;
    let this_update = encode_tlv(0x18, format_generalized_time(this_update_unix).as_bytes());
    let next_update = encode_tlv(0x18, format_generalized_time(next_update_unix).as_bytes());

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&encode_integer_u64(1)); // v2
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer_name);
    tbs_body.extend_from_slice(&this_update);
    tbs_body.extend_from_slice(&next_update);
    if !revoked_entries.is_empty() {
        let mut entries_inner = Vec::new();
        for &(serial, rev_time) in revoked_entries {
            let mut entry_body = encode_integer_u64(serial);
            entry_body.extend_from_slice(&encode_tlv(
                0x18,
                format_generalized_time(rev_time).as_bytes(),
            ));
            entries_inner.extend_from_slice(&encode_tlv(0x30, &entry_body));
        }
        tbs_body.extend_from_slice(&encode_tlv(0x30, &entries_inner));
    }
    let tbs_der = encode_tlv(0x30, &tbs_body);
    let sig: P256Signature = issuer_key.sign(&tbs_der);
    let sig_der = sig.to_der();
    let mut bit_val = Vec::with_capacity(1 + sig_der.as_bytes().len());
    bit_val.push(0x00);
    bit_val.extend_from_slice(sig_der.as_bytes());
    let sig_bits = encode_tlv(0x03, &bit_val);

    let mut crl_body = tbs_der;
    crl_body.extend_from_slice(&sig_alg);
    crl_body.extend_from_slice(&sig_bits);
    Ok(encode_tlv(0x30, &crl_body))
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

/// Strictly validates that `der` is a well-formed DER-encoded X.509 certificate.
pub fn validate_x509_cert_der(der: &[u8]) -> Result<(), String> {
    if der.is_empty() || der.len() > MAX_RFC3161_DER_BYTES {
        return Err("X.509 certificate DER outside size bounds".into());
    }
    Certificate::from_der(der)
        .map(|_| ())
        .map_err(|e| format!("invalid DER-encoded X.509 certificate: {e}"))
}

/// Finds the issuing CA certificate in `candidates_der` whose Subject DN matches
/// `subject_cert_der`'s Issuer DN (skipping self-matches when a distinct issuer exists).
pub fn find_issuer_cert_der<'a>(
    subject_cert_der: &[u8],
    candidates_der: &'a [Vec<u8>],
) -> Option<&'a [u8]> {
    let subj = Certificate::from_der(subject_cert_der).ok()?;
    for cand_der in candidates_der {
        if cand_der.as_slice() == subject_cert_der {
            continue;
        }
        if let Ok(cand) = Certificate::from_der(cand_der) {
            if cand.tbs_certificate.subject == subj.tbs_certificate.issuer {
                return Some(cand_der.as_slice());
            }
        }
    }
    None
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, &word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hash_with_oid(oid: ObjectIdentifier, data: &[u8]) -> Result<Vec<u8>, String> {
    if oid == OID_SHA256 {
        Ok(Sha256::digest(data).to_vec())
    } else if oid == OID_SHA384 {
        Ok(Sha384::digest(data).to_vec())
    } else if oid == OID_SHA512 {
        Ok(Sha512::digest(data).to_vec())
    } else if oid == OID_SHA1 {
        Ok(sha1_digest(data).to_vec())
    } else {
        Err(format!("unsupported OCSP CertID hash algorithm OID: {oid}"))
    }
}

/// Build an RFC 6960 DER-encoded `OCSPRequest` for `cert_der` issued by `issuer_cert_der`
/// using SHA-256 `CertID` hashes (`issuerNameHash`, `issuerKeyHash`, `serialNumber`).
pub fn build_ocsp_request_der(cert_der: &[u8], issuer_cert_der: &[u8]) -> Result<Vec<u8>, String> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| format!("invalid subject certificate DER for OCSPRequest: {e}"))?;
    let issuer = Certificate::from_der(issuer_cert_der)
        .map_err(|e| format!("invalid issuer certificate DER for OCSPRequest: {e}"))?;
    if cert.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err(
            "OCSPRequest issuer certificate subject does not match subject cert issuer".into(),
        );
    }
    let issuer_name_der = issuer
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| format!("failed to DER-encode issuer subject name: {e}"))?;
    let issuer_name_hash: [u8; 32] = Sha256::digest(&issuer_name_der).into();
    let issuer_key_hash: [u8; 32] = Sha256::digest(
        issuer
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes(),
    )
    .into();
    let serial_der = cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| format!("failed to DER-encode certificate serial number: {e}"))?;

    let hash_alg = encode_alg_id(&OID_SHA256, true)?;
    let mut cert_id_body = Vec::new();
    cert_id_body.extend_from_slice(&hash_alg);
    cert_id_body.extend_from_slice(&encode_tlv(0x04, &issuer_name_hash));
    cert_id_body.extend_from_slice(&encode_tlv(0x04, &issuer_key_hash));
    cert_id_body.extend_from_slice(&serial_der);
    let cert_id = encode_tlv(0x30, &cert_id_body);

    let single_req = encode_tlv(0x30, &cert_id);
    let request_list = encode_tlv(0x30, &single_req);
    let tbs_request = encode_tlv(0x30, &request_list);
    Ok(encode_tlv(0x30, &tbs_request))
}

/// Parsed RFC 6960 OCSP `CertID`: `(hash_oid, issuer_name_hash, issuer_key_hash, serial_der)`.
pub type OcspCertId = (ObjectIdentifier, Vec<u8>, Vec<u8>, Vec<u8>);

/// Parse the first `CertID` `(hash_oid, issuer_name_hash, issuer_key_hash, serial_der)`
/// from an RFC 6960 DER-encoded `OCSPRequest`.
pub fn parse_ocsp_request_first_cert_id(req_der: &[u8]) -> Result<OcspCertId, String> {
    if req_der.is_empty() || req_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("OCSPRequest outside size bounds".into());
    }
    let outer = expect_tag(req_der, 0x30, "OCSPRequest")?;
    let tbs = expect_tag(outer.value, 0x30, "TBSRequest")?;
    let mut cursor = tbs.value;
    if cursor.first() == Some(&0xA0) {
        let ver = parse_tlv(cursor)?;
        cursor = ver.rest;
    }
    if cursor.first() == Some(&0xA1) {
        let req_name = parse_tlv(cursor)?;
        cursor = req_name.rest;
    }
    let req_list = expect_tag(cursor, 0x30, "TBSRequest.requestList")?;
    let first_req = expect_tag(req_list.value, 0x30, "OCSP Request")?;
    let cert_id = expect_tag(first_req.value, 0x30, "CertID")?;
    let hash_alg = expect_tag(cert_id.value, 0x30, "CertID.hashAlgorithm")?;
    let hash_oid_tlv = expect_tag(hash_alg.value, 0x06, "CertID.hashAlgorithm.oid")?;
    let hash_oid = ObjectIdentifier::from_der(hash_oid_tlv.raw)
        .map_err(|_| "invalid CertID hashAlgorithm OID".to_string())?;
    let name_hash = expect_tag(hash_alg.rest, 0x04, "CertID.issuerNameHash")?;
    let key_hash = expect_tag(name_hash.rest, 0x04, "CertID.issuerKeyHash")?;
    let serial = expect_tag(key_hash.rest, 0x02, "CertID.serialNumber")?;
    Ok((
        hash_oid,
        name_hash.value.to_vec(),
        key_hash.value.to_vec(),
        serial.raw.to_vec(),
    ))
}

fn cert_matches_responder_id(cert: &Certificate, responder_id_tlv: Tlv<'_>) -> bool {
    match responder_id_tlv.tag {
        // [1] EXPLICIT Name (byName)
        0xA1 => cert
            .tbs_certificate
            .subject
            .to_der()
            .is_ok_and(|subj_der| subj_der.as_slice() == responder_id_tlv.value),
        // [2] EXPLICIT KeyHash (OCTET STRING)
        0xA2 => {
            let Ok(key_hash_tlv) = expect_tag(responder_id_tlv.value, 0x04, "ResponderID.byKey")
            else {
                return false;
            };
            let raw_pk = cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes();
            if key_hash_tlv.value.len() == 20 {
                sha1_digest(raw_pk).as_slice() == key_hash_tlv.value
            } else if key_hash_tlv.value.len() == 32 {
                Sha256::digest(raw_pk).as_slice() == key_hash_tlv.value
            } else {
                false
            }
        }
        _ => false,
    }
}

fn cert_has_ocsp_signing_eku(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return false;
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_EXT_KEY_USAGE {
            if let Ok(eku) = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()) {
                if eku.0.contains(&OID_KP_OCSP_SIGNING) {
                    return true;
                }
            }
        }
    }
    false
}

fn cert_valid_at(cert: &Certificate, unix_secs: u64) -> bool {
    let nb = cert
        .tbs_certificate
        .validity
        .not_before
        .to_unix_duration()
        .as_secs();
    let na = cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs();
    unix_secs >= nb && unix_secs <= na
}

fn verify_cert_issued_by(child: &Certificate, issuer: &Certificate) -> Result<(), String> {
    if child.tbs_certificate.issuer != issuer.tbs_certificate.subject {
        return Err("responder certificate issuer DN mismatch".into());
    }
    let tbs_der = child
        .tbs_certificate
        .to_der()
        .map_err(|_| "failed to DER-encode responder tbsCertificate".to_string())?;
    let sig_bytes = child
        .signature
        .as_bytes()
        .ok_or_else(|| "malformed responder certificate signature bitstring".to_string())?;
    let sig_params_der = child
        .signature_algorithm
        .parameters
        .as_ref()
        .map(|p| p.to_der())
        .transpose()
        .map_err(|_| "failed to encode responder signatureAlgorithm parameters".to_string())?;
    verify_sig_with_spki(
        child.signature_algorithm.oid,
        sig_params_der.as_deref(),
        None,
        issuer
            .tbs_certificate
            .subject_public_key_info
            .owned_to_ref(),
        &tbs_der,
        sig_bytes,
    )
}

/// Offline RFC 6960 verification of a DER-encoded `OCSPResponse` against a TSA certificate
/// chain and pinned root trust anchors at a deterministic evaluation time (`TSTInfo.genTime`).
///
/// Checks:
/// 1. `OCSPResponse.responseStatus == successful (0)` and `id-pkix-ocsp-basic`.
/// 2. Every `SingleResponse.certID` matches a `(cert, issuer)` pair in the TSA chain.
/// 3. `certStatus` is `good` (rejects `revoked` when `revocationTime <= eval_time`, and rejects `unknown`).
/// 4. Validity window covers `eval_time` (`thisUpdate <= eval_time` and `eval_time <= nextUpdate` if present).
/// 5. `BasicOCSPResponse` signature verifies under either the issuing CA directly or a CA-issued
///    delegated responder certificate carrying `id-kp-OCSPSigning` EKU and valid at `eval_time`.
pub fn verify_ocsp_response_for_cert_chain(
    ocsp_resp_der: &[u8],
    cms_certs_der: &[Vec<u8>],
    pinned_root_certs_der: &[Vec<u8>],
    eval_time: u64,
) -> Result<(), String> {
    if ocsp_resp_der.is_empty() || ocsp_resp_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("OCSPResponse outside size bounds".into());
    }
    let outer = expect_tag(ocsp_resp_der, 0x30, "OCSPResponse")?;
    if !outer.rest.is_empty() {
        return Err("trailing bytes after OCSPResponse".into());
    }
    let status_tlv = expect_tag(outer.value, 0x0A, "OCSPResponse.responseStatus")?;
    if status_tlv.value != [0x00] {
        return Err(format!(
            "OCSPResponse status is not successful (code={:?})",
            status_tlv.value
        ));
    }
    let resp_bytes_ctx = expect_tag(status_tlv.rest, 0xA0, "OCSPResponse.responseBytes [0]")?;
    let resp_bytes = expect_tag(resp_bytes_ctx.value, 0x30, "ResponseBytes")?;
    let resp_type_tlv = expect_tag(resp_bytes.value, 0x06, "ResponseBytes.responseType")?;
    let resp_type = ObjectIdentifier::from_der(resp_type_tlv.raw)
        .map_err(|_| "invalid OCSP responseType OID".to_string())?;
    if resp_type != OID_PKIX_OCSP_BASIC {
        return Err(format!("unsupported OCSP responseType OID: {resp_type}"));
    }
    let basic_oct = expect_tag(resp_type_tlv.rest, 0x04, "ResponseBytes.response")?;

    let basic = expect_tag(basic_oct.value, 0x30, "BasicOCSPResponse")?;
    if !basic.rest.is_empty() {
        return Err("trailing bytes after BasicOCSPResponse".into());
    }
    let tbs_tlv = expect_tag(basic.value, 0x30, "BasicOCSPResponse.tbsResponseData")?;
    let sig_alg_tlv = expect_tag(tbs_tlv.rest, 0x30, "BasicOCSPResponse.signatureAlgorithm")?;
    let sig_alg_oid_tlv = expect_tag(sig_alg_tlv.value, 0x06, "signatureAlgorithm.oid")?;
    let sig_alg_oid = ObjectIdentifier::from_der(sig_alg_oid_tlv.raw)
        .map_err(|_| "invalid BasicOCSPResponse signatureAlgorithm OID".to_string())?;
    let sig_alg_params = if sig_alg_oid_tlv.rest.is_empty() {
        None
    } else {
        Some(sig_alg_oid_tlv.rest)
    };
    let sig_bits_tlv = expect_tag(sig_alg_tlv.rest, 0x03, "BasicOCSPResponse.signature")?;
    if sig_bits_tlv.value.is_empty() || sig_bits_tlv.value[0] != 0x00 {
        return Err("malformed BasicOCSPResponse signature BIT STRING".into());
    }
    let sig_bytes = &sig_bits_tlv.value[1..];

    let mut attached_certs: Vec<Certificate> = Vec::new();
    if !sig_bits_tlv.rest.is_empty() {
        let certs_ctx = expect_tag(sig_bits_tlv.rest, 0xA0, "BasicOCSPResponse.certs [0]")?;
        let certs_seq = expect_tag(certs_ctx.value, 0x30, "BasicOCSPResponse.certs SEQUENCE")?;
        let mut c = certs_seq.value;
        while !c.is_empty() {
            let one = expect_tag(c, 0x30, "OCSP responder Certificate")?;
            let cert = Certificate::from_der(one.raw)
                .map_err(|e| format!("invalid OCSP responder certificate DER: {e}"))?;
            attached_certs.push(cert);
            c = one.rest;
        }
    }

    // Parse ResponseData
    let mut rd_cursor = tbs_tlv.value;
    if rd_cursor.first() == Some(&0xA0) {
        let ver = parse_tlv(rd_cursor)?;
        rd_cursor = ver.rest;
    }
    let responder_id_tlv = parse_tlv(rd_cursor)?;
    if responder_id_tlv.tag != 0xA1 && responder_id_tlv.tag != 0xA2 {
        return Err("invalid OCSP ResponderID tag".into());
    }
    let produced_at_tlv = expect_tag(responder_id_tlv.rest, 0x18, "ResponseData.producedAt")?;
    let produced_at = parse_generalized_time(produced_at_tlv.value)?;
    let responses_seq = expect_tag(produced_at_tlv.rest, 0x30, "ResponseData.responses")?;
    if responses_seq.value.is_empty() {
        return Err("OCSP ResponseData contains no SingleResponse entries".into());
    }

    let mut cms_certs = Vec::new();
    for der in cms_certs_der {
        if let Ok(c) = Certificate::from_der(der) {
            cms_certs.push(c);
        }
    }
    let mut all_issuers = cms_certs.clone();
    for der in pinned_root_certs_der {
        if let Ok(c) = Certificate::from_der(der) {
            all_issuers.push(c);
        }
    }
    if cms_certs.is_empty() || all_issuers.is_empty() {
        return Err("cannot verify OCSP response without TSA certificates and issuers".into());
    }

    let mut sr_cursor = responses_seq.value;
    while !sr_cursor.is_empty() {
        let sr = expect_tag(sr_cursor, 0x30, "SingleResponse")?;
        sr_cursor = sr.rest;

        let cert_id = expect_tag(sr.value, 0x30, "SingleResponse.certID")?;
        let hash_alg = expect_tag(cert_id.value, 0x30, "CertID.hashAlgorithm")?;
        let hash_oid_tlv = expect_tag(hash_alg.value, 0x06, "CertID.hashAlgorithm.oid")?;
        let hash_oid = ObjectIdentifier::from_der(hash_oid_tlv.raw)
            .map_err(|_| "invalid SingleResponse CertID hashAlgorithm OID".to_string())?;
        let name_hash = expect_tag(hash_alg.rest, 0x04, "CertID.issuerNameHash")?;
        let key_hash = expect_tag(name_hash.rest, 0x04, "CertID.issuerKeyHash")?;
        let serial_tlv = expect_tag(key_hash.rest, 0x02, "CertID.serialNumber")?;

        // Match CertID against a (subject, issuer) pair in the TSA chain.
        let mut matched_issuer: Option<&Certificate> = None;
        for subj in &cms_certs {
            let Ok(subj_serial_der) = subj.tbs_certificate.serial_number.to_der() else {
                continue;
            };
            if subj_serial_der.as_slice() != serial_tlv.raw {
                continue;
            }
            for issuer in &all_issuers {
                if issuer.tbs_certificate.subject != subj.tbs_certificate.issuer {
                    continue;
                }
                let Ok(issuer_name_der) = issuer.tbs_certificate.subject.to_der() else {
                    continue;
                };
                let Ok(expected_name_hash) = hash_with_oid(hash_oid, &issuer_name_der) else {
                    continue;
                };
                let Ok(expected_key_hash) = hash_with_oid(
                    hash_oid,
                    issuer
                        .tbs_certificate
                        .subject_public_key_info
                        .subject_public_key
                        .raw_bytes(),
                ) else {
                    continue;
                };
                if expected_name_hash.as_slice() == name_hash.value
                    && expected_key_hash.as_slice() == key_hash.value
                {
                    matched_issuer = Some(issuer);
                    break;
                }
            }
            if matched_issuer.is_some() {
                break;
            }
        }
        let issuer_cert = matched_issuer.ok_or_else(|| {
            "OCSP SingleResponse CertID does not match any certificate in TSA chain".to_string()
        })?;

        // Verify CertStatus
        let status = parse_tlv(cert_id.rest)?;
        match status.tag {
            // [0] IMPLICIT NULL (good)
            0x80 => {
                if !status.value.is_empty() {
                    return Err("malformed OCSP good CertStatus".into());
                }
            }
            // [1] IMPLICIT RevokedInfo
            0xA1 => {
                let rev_time_tlv = expect_tag(status.value, 0x18, "RevokedInfo.revocationTime")?;
                let rev_time = parse_generalized_time(rev_time_tlv.value)?;
                if rev_time <= eval_time {
                    return Err(format!(
                        "TSA certificate revoked in OCSP response at {rev_time} (eval_time={eval_time})"
                    ));
                }
            }
            // [2] IMPLICIT NULL (unknown)
            0x82 => {
                return Err("OCSP CertStatus is unknown (fail-closed)".into());
            }
            other => {
                return Err(format!("invalid OCSP CertStatus tag 0x{other:02x}"));
            }
        }

        // Verify validity window against eval_time (TSTInfo.genTime)
        let this_update_tlv = expect_tag(status.rest, 0x18, "SingleResponse.thisUpdate")?;
        let this_update = parse_generalized_time(this_update_tlv.value)?;
        if this_update > eval_time {
            return Err(format!(
                "OCSP response thisUpdate ({this_update}) is after TSTInfo.genTime ({eval_time})"
            ));
        }
        let mut tail = this_update_tlv.rest;
        if tail.first() == Some(&0xA0) {
            let next_ctx = parse_tlv(tail)?;
            let next_update_tlv = expect_tag(next_ctx.value, 0x18, "SingleResponse.nextUpdate")?;
            let next_update = parse_generalized_time(next_update_tlv.value)?;
            if next_update < this_update {
                return Err("OCSP response nextUpdate precedes thisUpdate".into());
            }
            if eval_time > next_update {
                return Err(format!(
                    "OCSP response expired at {next_update} before TSTInfo.genTime ({eval_time})"
                ));
            }
            tail = next_ctx.rest;
        }
        if tail.first() == Some(&0xA1) {
            let _single_exts = parse_tlv(tail)?;
        }

        // Verify responder signature & authorization chain (RFC 6960 §4.2.2.2)
        let mut sig_verified = false;
        // Model 1: Issuing CA signed the OCSP response directly.
        if cert_matches_responder_id(issuer_cert, responder_id_tlv)
            && cert_valid_at(issuer_cert, eval_time)
            && cert_valid_at(issuer_cert, produced_at)
            && verify_sig_with_spki(
                sig_alg_oid,
                sig_alg_params,
                None,
                issuer_cert
                    .tbs_certificate
                    .subject_public_key_info
                    .owned_to_ref(),
                tbs_tlv.raw,
                sig_bytes,
            )
            .is_ok()
        {
            sig_verified = true;
        }

        // Model 2: Delegated OCSP responder certificate issued by issuer_cert with id-kp-OCSPSigning EKU.
        if !sig_verified {
            for resp_cert in &attached_certs {
                if !cert_matches_responder_id(resp_cert, responder_id_tlv) {
                    continue;
                }
                if !cert_has_ocsp_signing_eku(resp_cert) {
                    continue;
                }
                if !cert_valid_at(resp_cert, eval_time) || !cert_valid_at(resp_cert, produced_at) {
                    continue;
                }
                if verify_cert_issued_by(resp_cert, issuer_cert).is_err() {
                    continue;
                }
                if verify_sig_with_spki(
                    sig_alg_oid,
                    sig_alg_params,
                    None,
                    resp_cert
                        .tbs_certificate
                        .subject_public_key_info
                        .owned_to_ref(),
                    tbs_tlv.raw,
                    sig_bytes,
                )
                .is_ok()
                {
                    sig_verified = true;
                    break;
                }
            }
        }

        if !sig_verified {
            return Err(
                "OCSP responder signature or authorization chain verification failed".into(),
            );
        }
    }

    Ok(())
}

/// Offline RFC 6960 verification of all DER-encoded `OCSPResponse` entries for an
/// RFC 3161 CMS `TimeStampToken` against pinned TSA trust anchors at `gen_time`.
pub fn verify_cms_ocsp_responses_offline(
    token_der: &[u8],
    pinned_root_certs_der: &[Vec<u8>],
    ocsp_responses_der: &[Vec<u8>],
    gen_time: u64,
) -> Result<(), String> {
    if ocsp_responses_der.is_empty() {
        return Ok(());
    }
    let cms_certs = extract_cms_certificates_der(token_der)?;
    for (idx, resp_der) in ocsp_responses_der.iter().enumerate() {
        verify_ocsp_response_for_cert_chain(resp_der, &cms_certs, pinned_root_certs_der, gen_time)
            .map_err(|e| format!("OCSP response [{idx}] verification failed: {e}"))?;
    }
    Ok(())
}

/// Certificate status used when constructing test RFC 6960 OCSP responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspTestCertStatus {
    Good,
    Revoked(u64),
    Unknown,
}

/// Build a signed RFC 6960 DER `OCSPResponse` using a P-256 responder key (either the issuing CA
/// directly when `responder_cert_der` is `None`, or a delegated responder cert when `Some`).
#[allow(clippy::too_many_arguments)]
pub fn build_p256_ocsp_response_der(
    cert_der: &[u8],
    issuer_cert_der: &[u8],
    responder_seed: &[u8; 32],
    responder_cert_der: Option<&[u8]>,
    status: OcspTestCertStatus,
    produced_at_unix: u64,
    this_update_unix: u64,
    next_update_unix: Option<u64>,
) -> Result<Vec<u8>, String> {
    use p256::ecdsa::signature::Signer as _;
    let cert = Certificate::from_der(cert_der).map_err(|_| "invalid subject cert DER")?;
    let issuer = Certificate::from_der(issuer_cert_der).map_err(|_| "invalid issuer cert DER")?;
    let responder_cert = match responder_cert_der {
        Some(der) => Certificate::from_der(der).map_err(|_| "invalid responder cert DER")?,
        None => issuer.clone(),
    };
    let responder_key = p256::ecdsa::SigningKey::from_bytes(responder_seed.into())
        .map_err(|_| "invalid P-256 responder seed")?;

    // CertID (SHA-256)
    let issuer_name_der = issuer
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| e.to_string())?;
    let issuer_name_hash: [u8; 32] = Sha256::digest(&issuer_name_der).into();
    let issuer_key_hash: [u8; 32] = Sha256::digest(
        issuer
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes(),
    )
    .into();
    let serial_der = cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| e.to_string())?;

    let mut cert_id_body = encode_alg_id(&OID_SHA256, true)?;
    cert_id_body.extend_from_slice(&encode_tlv(0x04, &issuer_name_hash));
    cert_id_body.extend_from_slice(&encode_tlv(0x04, &issuer_key_hash));
    cert_id_body.extend_from_slice(&serial_der);
    let cert_id = encode_tlv(0x30, &cert_id_body);

    let cert_status_tlv = match status {
        OcspTestCertStatus::Good => encode_tlv(0x80, &[]),
        OcspTestCertStatus::Revoked(rev_time) => {
            let rev_gt = encode_tlv(0x18, format_generalized_time(rev_time).as_bytes());
            encode_tlv(0xA1, &rev_gt)
        }
        OcspTestCertStatus::Unknown => encode_tlv(0x82, &[]),
    };

    let mut sr_body = cert_id;
    sr_body.extend_from_slice(&cert_status_tlv);
    sr_body.extend_from_slice(&encode_tlv(
        0x18,
        format_generalized_time(this_update_unix).as_bytes(),
    ));
    if let Some(nu) = next_update_unix {
        let nu_gt = encode_tlv(0x18, format_generalized_time(nu).as_bytes());
        sr_body.extend_from_slice(&encode_tlv(0xA0, &nu_gt));
    }
    let single_response = encode_tlv(0x30, &sr_body);
    let responses = encode_tlv(0x30, &single_response);

    let responder_name_der = responder_cert
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| e.to_string())?;
    let responder_id = encode_tlv(0xA1, &responder_name_der);
    let produced_at = encode_tlv(0x18, format_generalized_time(produced_at_unix).as_bytes());

    let mut rd_body = Vec::new();
    rd_body.extend_from_slice(&responder_id);
    rd_body.extend_from_slice(&produced_at);
    rd_body.extend_from_slice(&responses);
    let tbs_response_data = encode_tlv(0x30, &rd_body);

    let sig_alg = encode_alg_id(&OID_ECDSA_WITH_SHA256, false)?;
    let sig: P256Signature = responder_key.sign(&tbs_response_data);
    let sig_der = sig.to_der();
    let mut bit_val = Vec::with_capacity(1 + sig_der.as_bytes().len());
    bit_val.push(0x00);
    bit_val.extend_from_slice(sig_der.as_bytes());
    let sig_bits = encode_tlv(0x03, &bit_val);

    let mut basic_body = tbs_response_data;
    basic_body.extend_from_slice(&sig_alg);
    basic_body.extend_from_slice(&sig_bits);
    if let Some(der) = responder_cert_der {
        let certs_seq = encode_tlv(0x30, der);
        basic_body.extend_from_slice(&encode_tlv(0xA0, &certs_seq));
    }
    let basic_resp = encode_tlv(0x30, &basic_body);

    let mut rb_body = OID_PKIX_OCSP_BASIC.to_der().map_err(|e| e.to_string())?;
    rb_body.extend_from_slice(&encode_tlv(0x04, &basic_resp));
    let response_bytes = encode_tlv(0x30, &rb_body);

    let mut ocsp_body = encode_tlv(0x0A, &[0x00]); // successful
    ocsp_body.extend_from_slice(&encode_tlv(0xA0, &response_bytes));
    Ok(encode_tlv(0x30, &ocsp_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2pa::cose::build_p256_cert_der;
    use der::asn1::{BitString, OctetString};
    use der::{Any, DateTime};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p384::ecdsa::SigningKey as P384SigningKey;
    use rand::{rngs::StdRng, SeedableRng};
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::RsaPrivateKey;
    use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use std::str::FromStr;
    use x509_cert::{
        crl::{RevokedCert, TbsCertList},
        ext::Extension,
        name::Name,
        serial_number::SerialNumber,
        time::{Time, Validity},
        TbsCertificate, Version,
    };

    fn test_tsa_chain() -> (Vec<u8>, Vec<u8>, P256SigningKey, P256SigningKey) {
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
        let leaf_der = build_p256_tsa_leaf_cert_der_with_cdp(
            2,
            "Arkhe Test TSA Signer",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            leaf_key.verifying_key(),
            &root_key,
            true,
            Some("https://crl.arkhe.test/tsa.crl"),
            None,
        )
        .unwrap();
        (root_der, leaf_der, root_key, leaf_key)
    }

    fn build_cms_token_custom(
        message_imprint: &[u8; 32],
        serial_number: u64,
        gen_time: u64,
        digest_alg: CmsDigestAlg,
        sig_alg_der: &[u8],
        sid_der: &[u8],
        cert_chain_der: &[Vec<u8>],
        crls_der: &[Vec<u8>],
        sign_fn: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let tst_info_der = build_tst_info_der(message_imprint, serial_number, gen_time).unwrap();
        let ct_oid_der = OID_CONTENT_TYPE.to_der().unwrap();
        let tst_oid_der = OID_CT_TST_INFO.to_der().unwrap();
        let mut attr_ct_body = ct_oid_der;
        attr_ct_body.extend_from_slice(&encode_tlv(0x31, &tst_oid_der));
        let attr_ct = encode_tlv(0x30, &attr_ct_body);

        let md_oid_der = OID_MESSAGE_DIGEST.to_der().unwrap();
        let tst_digest = digest_alg.digest(&tst_info_der);
        let mut attr_md_body = md_oid_der;
        attr_md_body.extend_from_slice(&encode_tlv(0x31, &encode_tlv(0x04, &tst_digest)));
        let attr_md = encode_tlv(0x30, &attr_md_body);

        let mut attrs_inner = Vec::new();
        attrs_inner.extend_from_slice(&attr_ct);
        attrs_inner.extend_from_slice(&attr_md);

        let signed_attrs_for_sig = encode_tlv(0x31, &attrs_inner);
        let sig_bytes = sign_fn(&signed_attrs_for_sig);

        let digest_oid = match digest_alg {
            CmsDigestAlg::Sha256 => OID_SHA256,
            CmsDigestAlg::Sha384 => OID_SHA384,
            CmsDigestAlg::Sha512 => OID_SHA512,
        };
        let digest_alg_der = encode_alg_id(&digest_oid, true).unwrap();

        let mut signer_info_body = Vec::new();
        let si_ver = if sid_der[0] == 0x80 { 3 } else { 1 };
        signer_info_body.extend_from_slice(&encode_integer_u64(si_ver));
        signer_info_body.extend_from_slice(sid_der);
        signer_info_body.extend_from_slice(&digest_alg_der);
        signer_info_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
        signer_info_body.extend_from_slice(sig_alg_der);
        signer_info_body.extend_from_slice(&encode_tlv(0x04, &sig_bytes));
        let signer_info = encode_tlv(0x30, &signer_info_body);

        let mut eci_body = tst_oid_der;
        eci_body.extend_from_slice(&encode_tlv(0xA0, &encode_tlv(0x04, &tst_info_der)));
        let eci = encode_tlv(0x30, &eci_body);

        let mut certs_inner = Vec::new();
        for c in cert_chain_der {
            certs_inner.extend_from_slice(c);
        }

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&encode_integer_u64(3));
        sd_body.extend_from_slice(&encode_tlv(0x31, &digest_alg_der));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&encode_tlv(0xA0, &certs_inner));
        if !crls_der.is_empty() {
            let mut crls_inner = Vec::new();
            for crl in crls_der {
                crls_inner.extend_from_slice(crl);
            }
            sd_body.extend_from_slice(&encode_tlv(0xA1, &crls_inner));
        }
        sd_body.extend_from_slice(&encode_tlv(0x31, &signer_info));
        let signed_data = encode_tlv(0x30, &sd_body);

        let mut ci_body = OID_SIGNED_DATA.to_der().unwrap();
        ci_body.extend_from_slice(&encode_tlv(0xA0, &signed_data));
        encode_tlv(0x30, &ci_body)
    }

    fn issuer_and_serial_sid(cert_der: &[u8]) -> Vec<u8> {
        let cert = Certificate::from_der(cert_der).unwrap();
        let mut body = cert.tbs_certificate.issuer.to_der().unwrap();
        body.extend_from_slice(&cert.tbs_certificate.serial_number.to_der().unwrap());
        encode_tlv(0x30, &body)
    }

    fn build_p256_crl_der(
        issuer_cn: &str,
        issuer_key: &P256SigningKey,
        this_update_unix: u64,
        revoked_serial: u8,
        revocation_date_unix: u64,
    ) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let issuer = Name::from_str(&format!("CN={issuer_cn}")).unwrap();
        let tu = DateTime::from_unix_duration(core::time::Duration::from_secs(this_update_unix))
            .unwrap();
        let rd =
            DateTime::from_unix_duration(core::time::Duration::from_secs(revocation_date_unix))
                .unwrap();
        let sig_alg = AlgorithmIdentifierOwned {
            oid: OID_ECDSA_WITH_SHA256,
            parameters: None,
        };
        let tbs = TbsCertList {
            version: Version::V2,
            signature: sig_alg.clone(),
            issuer,
            this_update: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(tu)),
            next_update: None,
            revoked_certificates: Some(vec![RevokedCert {
                serial_number: SerialNumber::from(revoked_serial),
                revocation_date: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(rd)),
                crl_entry_extensions: None,
            }]),
            crl_extensions: None,
        };
        let tbs_der = tbs.to_der().unwrap();
        let sig: P256Signature = issuer_key.sign(&tbs_der);
        let crl = CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
        };
        crl.to_der().unwrap()
    }

    fn build_p384_cert_der(
        serial: u8,
        subject_cn: &str,
        issuer_cn: &str,
        not_before_unix: u64,
        not_after_unix: u64,
        subject_vk: &P384VerifyingKey,
        issuer_sk: &P384SigningKey,
        is_ca: bool,
        ski: Option<&[u8]>,
    ) -> Vec<u8> {
        use p384::ecdsa::signature::Signer as _;
        let subject = Name::from_str(&format!("CN={subject_cn}")).unwrap();
        let issuer = Name::from_str(&format!("CN={issuer_cn}")).unwrap();
        let nb =
            DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix)).unwrap();
        let na =
            DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix)).unwrap();
        let validity = Validity {
            not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
            not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
        };
        let curve_any = Any::encode_from(&OID_SECP384R1).unwrap();
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: OID_EC_PUBLIC_KEY,
                parameters: Some(curve_any),
            },
            subject_public_key: BitString::from_bytes(subject_vk.to_sec1_point(false).as_bytes())
                .unwrap(),
        };
        let bc_der = BasicConstraints {
            ca: is_ca,
            path_len_constraint: None,
        }
        .to_der()
        .unwrap();
        let ku_flags = if is_ca {
            KeyUsages::KeyCertSign | KeyUsages::CRLSign
        } else {
            KeyUsages::DigitalSignature.into()
        };
        let ku_der = KeyUsage(ku_flags).to_der().unwrap();
        let mut extensions = vec![
            Extension {
                extn_id: OID_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(bc_der).unwrap(),
            },
            Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(ku_der).unwrap(),
            },
        ];
        if !is_ca {
            let eku_der = ExtendedKeyUsage(vec![OID_KP_TIMESTAMPING])
                .to_der()
                .unwrap();
            extensions.push(Extension {
                extn_id: OID_EXT_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(eku_der).unwrap(),
            });
        }
        if let Some(ski_bytes) = ski {
            let ski_der = encode_tlv(0x04, ski_bytes);
            extensions.push(Extension {
                extn_id: OID_SUBJECT_KEY_IDENTIFIER,
                critical: false,
                extn_value: OctetString::new(ski_der).unwrap(),
            });
        }
        let sig_alg = AlgorithmIdentifierOwned {
            oid: OID_ECDSA_WITH_SHA384,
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
        let tbs_der = tbs.to_der().unwrap();
        let sig: P384Signature = issuer_sk.sign(&tbs_der);
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
        };
        cert.to_der().unwrap()
    }

    fn build_rsa_cert_der(
        serial: u8,
        subject_cn: &str,
        issuer_cn: &str,
        not_before_unix: u64,
        not_after_unix: u64,
        subject_pub: &RsaPublicKey,
        issuer_priv: &RsaPrivateKey,
        is_ca: bool,
    ) -> Vec<u8> {
        let subject = Name::from_str(&format!("CN={subject_cn}")).unwrap();
        let issuer = Name::from_str(&format!("CN={issuer_cn}")).unwrap();
        let nb =
            DateTime::from_unix_duration(core::time::Duration::from_secs(not_before_unix)).unwrap();
        let na =
            DateTime::from_unix_duration(core::time::Duration::from_secs(not_after_unix)).unwrap();
        let validity = Validity {
            not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
            not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
        };
        let pub_pkcs1 = subject_pub.to_pkcs1_der().unwrap();
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: OID_RSA_ENCRYPTION,
                parameters: Some(Any::from_der(&[0x05, 0x00]).unwrap()),
            },
            subject_public_key: BitString::from_bytes(pub_pkcs1.as_bytes()).unwrap(),
        };
        let bc_der = BasicConstraints {
            ca: is_ca,
            path_len_constraint: None,
        }
        .to_der()
        .unwrap();
        let ku_flags = if is_ca {
            KeyUsages::KeyCertSign | KeyUsages::CRLSign
        } else {
            KeyUsages::DigitalSignature.into()
        };
        let ku_der = KeyUsage(ku_flags).to_der().unwrap();
        let mut extensions = vec![
            Extension {
                extn_id: OID_BASIC_CONSTRAINTS,
                critical: true,
                extn_value: OctetString::new(bc_der).unwrap(),
            },
            Extension {
                extn_id: OID_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(ku_der).unwrap(),
            },
        ];
        if !is_ca {
            let eku_der = ExtendedKeyUsage(vec![OID_KP_TIMESTAMPING])
                .to_der()
                .unwrap();
            extensions.push(Extension {
                extn_id: OID_EXT_KEY_USAGE,
                critical: true,
                extn_value: OctetString::new(eku_der).unwrap(),
            });
        }
        let sig_alg = AlgorithmIdentifierOwned {
            oid: OID_SHA256_WITH_RSA,
            parameters: Some(Any::from_der(&[0x05, 0x00]).unwrap()),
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
        let tbs_der = tbs.to_der().unwrap();
        let digest = Sha256::digest(&tbs_der);
        let sig = issuer_priv
            .sign(Pkcs1v15Sign::new::<Sha256>(), &digest)
            .unwrap();
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: sig_alg,
            signature: BitString::from_bytes(&sig).unwrap(),
        };
        cert.to_der().unwrap()
    }

    #[test]
    fn rfc3161_cms_token_roundtrip_verifies_and_rejects_tampering() {
        let (root_der, leaf_der, _root_key, leaf_key) = test_tsa_chain();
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

        // CDP extraction roundtrip
        let cdps = extract_crl_distribution_points(&leaf_der);
        assert_eq!(cdps, vec!["https://crl.arkhe.test/tsa.crl".to_string()]);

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

    #[test]
    fn rfc3161_verifies_p384_tsa_with_ski_and_unordered_chain() {
        use p384::ecdsa::signature::Signer as _;
        let root_sk = P384SigningKey::from_bytes(&[0x41u8; 48].into()).unwrap();
        let inter_sk = P384SigningKey::from_bytes(&[0x42u8; 48].into()).unwrap();
        let leaf_sk = P384SigningKey::from_bytes(&[0x43u8; 48].into()).unwrap();
        let leaf_ski = [0x99u8; 20];

        let root_der = build_p384_cert_der(
            1,
            "Public P-384 TSA Root",
            "Public P-384 TSA Root",
            1_000,
            10_000,
            root_sk.verifying_key(),
            &root_sk,
            true,
            None,
        );
        let inter_der = build_p384_cert_der(
            2,
            "Public P-384 TSA Intermediate",
            "Public P-384 TSA Root",
            1_000,
            10_000,
            inter_sk.verifying_key(),
            &root_sk,
            true,
            None,
        );
        let leaf_der = build_p384_cert_der(
            3,
            "Public P-384 TSA Leaf",
            "Public P-384 TSA Intermediate",
            1_000,
            10_000,
            leaf_sk.verifying_key(),
            &inter_sk,
            false,
            Some(&leaf_ski),
        );

        let imprint = [0xCDu8; 32];
        let sig_alg_der = encode_alg_id(&OID_ECDSA_WITH_SHA384, false).unwrap();
        let sid_ski = encode_tlv(0x80, &leaf_ski);
        // Intentionally put intermediate BEFORE leaf in CMS certificates set.
        let token = build_cms_token_custom(
            &imprint,
            101,
            5_000,
            CmsDigestAlg::Sha384,
            &sig_alg_der,
            &sid_ski,
            &[inter_der, leaf_der],
            &[],
            |payload| {
                let sig: P384Signature = leaf_sk.sign(payload);
                sig.to_der().as_bytes().to_vec()
            },
        );
        let verified = verify_rfc3161_cms_token(&token, &imprint, &[root_der])
            .expect("P-384 SHA-384 TSA token with SKI sid must verify");
        assert_eq!(verified.gen_time, 5_000);
        assert!(verified.tsa_subject.contains("Public P-384 TSA Leaf"));
    }

    #[test]
    fn rfc3161_verifies_rsa_pkcs1v15_and_rsa_pss_tsa_tokens() {
        let mut rng = StdRng::seed_from_u64(0xA11CE_3161);
        let root_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let leaf_priv = RsaPrivateKey::new(&mut rng, 2048).unwrap();

        let root_der = build_rsa_cert_der(
            1,
            "Public RSA TSA Root",
            "Public RSA TSA Root",
            1_000,
            10_000,
            &RsaPublicKey::from(&root_priv),
            &root_priv,
            true,
        );
        let leaf_der = build_rsa_cert_der(
            2,
            "Public RSA TSA Signer",
            "Public RSA TSA Root",
            1_000,
            10_000,
            &RsaPublicKey::from(&leaf_priv),
            &root_priv,
            false,
        );
        let imprint = [0xEFu8; 32];
        let sid = issuer_and_serial_sid(&leaf_der);

        // 1. RSA PKCS#1 v1.5 using rsaEncryption OID + SHA-512 in SignerInfo.digestAlgorithm (common in public TSAs).
        let rsa_enc_alg = encode_alg_id(&OID_RSA_ENCRYPTION, true).unwrap();
        let pkcs1_token = build_cms_token_custom(
            &imprint,
            201,
            5_500,
            CmsDigestAlg::Sha512,
            &rsa_enc_alg,
            &sid,
            std::slice::from_ref(&leaf_der),
            &[],
            |payload| {
                let digest = Sha512::digest(payload);
                leaf_priv
                    .sign(Pkcs1v15Sign::new::<Sha512>(), &digest)
                    .unwrap()
            },
        );
        let verified_pkcs1 =
            verify_rfc3161_cms_token(&pkcs1_token, &imprint, std::slice::from_ref(&root_der))
                .expect("RSA PKCS#1 v1.5 SHA-512 TSA token must verify");
        assert_eq!(verified_pkcs1.gen_time, 5_500);

        // 2. RSA-PSS with SHA-256 and explicit RSASSA-PSS-params.
        let sha256_alg = encode_alg_id(&OID_SHA256, true).unwrap();
        let mut mgf1_body = OID_MGF1.to_der().unwrap();
        mgf1_body.extend_from_slice(&sha256_alg);
        let mgf1_alg = encode_tlv(0x30, &mgf1_body);
        let mut pss_params_body = Vec::new();
        pss_params_body.extend_from_slice(&encode_tlv(0xA0, &sha256_alg));
        pss_params_body.extend_from_slice(&encode_tlv(0xA1, &mgf1_alg));
        pss_params_body.extend_from_slice(&encode_tlv(0xA2, &encode_integer_u64(32)));
        let pss_params = encode_tlv(0x30, &pss_params_body);
        let mut pss_alg_body = OID_RSASSA_PSS.to_der().unwrap();
        pss_alg_body.extend_from_slice(&pss_params);
        let pss_alg_der = encode_tlv(0x30, &pss_alg_body);

        let pss_token = build_cms_token_custom(
            &imprint,
            202,
            5_600,
            CmsDigestAlg::Sha256,
            &pss_alg_der,
            &sid,
            &[leaf_der],
            &[],
            |payload| {
                let digest = Sha256::digest(payload);
                leaf_priv
                    .sign_with_rng(&mut rng, Pss::new_with_salt::<Sha256>(32), &digest)
                    .unwrap()
            },
        );
        let verified_pss = verify_rfc3161_cms_token(&pss_token, &imprint, &[root_der])
            .expect("RSA-PSS SHA-256 TSA token must verify");
        assert_eq!(verified_pss.gen_time, 5_600);
    }

    #[test]
    fn rfc3161_rejects_mismatched_sid_missing_eku_and_revoked_crl_leaf() {
        use p256::ecdsa::signature::Signer as _;
        let (root_der, leaf_der, root_key, leaf_key) = test_tsa_chain();
        let imprint = [0x5Au8; 32];
        let ecdsa_alg = encode_alg_id(&OID_ECDSA_WITH_SHA256, false).unwrap();

        // 1. Mismatched SignerInfo.sid (wrong serial number) must fail with sid error.
        let leaf_cert = Certificate::from_der(&leaf_der).unwrap();
        let mut bad_sid_body = leaf_cert.tbs_certificate.issuer.to_der().unwrap();
        bad_sid_body.extend_from_slice(&encode_integer_u64(999));
        let bad_sid = encode_tlv(0x30, &bad_sid_body);
        let bad_sid_token = build_cms_token_custom(
            &imprint,
            301,
            5_000,
            CmsDigestAlg::Sha256,
            &ecdsa_alg,
            &bad_sid,
            std::slice::from_ref(&leaf_der),
            &[],
            |payload| {
                let sig: P256Signature = leaf_key.sign(payload);
                sig.to_der().as_bytes().to_vec()
            },
        );
        let err =
            verify_rfc3161_cms_token(&bad_sid_token, &imprint, std::slice::from_ref(&root_der))
                .unwrap_err();
        assert!(
            err.contains("SignerInfo.sid"),
            "expected SignerInfo.sid error, got: {err}"
        );

        // 2. Leaf certificate missing id-kp-timeStamping EKU must fail with EKU error.
        let no_eku_leaf_der = build_p256_tsa_leaf_cert_der(
            3,
            "Unauthorized Non-TSA Leaf",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            leaf_key.verifying_key(),
            &root_key,
            false,
        )
        .unwrap();
        let no_eku_token =
            build_rfc3161_cms_token_der(&imprint, 302, 5_000, &leaf_key, &[no_eku_leaf_der])
                .unwrap();
        let err =
            verify_rfc3161_cms_token(&no_eku_token, &imprint, std::slice::from_ref(&root_der))
                .unwrap_err();
        assert!(
            err.contains("id-kp-timeStamping"),
            "expected id-kp-timeStamping EKU error, got: {err}"
        );

        // 3. Leaf certificate revoked in embedded CMS CRL at or before genTime must fail.
        let crl_revoked_before =
            build_p256_crl_der("Arkhe Test TSA Root CA", &root_key, 4_500, 2, 4_000);
        let sid = issuer_and_serial_sid(&leaf_der);
        let revoked_token = build_cms_token_custom(
            &imprint,
            303,
            5_000,
            CmsDigestAlg::Sha256,
            &ecdsa_alg,
            &sid,
            std::slice::from_ref(&leaf_der),
            &[crl_revoked_before],
            |payload| {
                let sig: P256Signature = leaf_key.sign(payload);
                sig.to_der().as_bytes().to_vec()
            },
        );
        let err =
            verify_rfc3161_cms_token(&revoked_token, &imprint, std::slice::from_ref(&root_der))
                .unwrap_err();
        assert!(
            err.contains("revoked") && err.contains("CRL"),
            "expected CRL revocation error, got: {err}"
        );

        // 4. Leaf revoked strictly AFTER genTime (e.g. genTime=5000, revokedAt=6000) still verifies.
        let crl_revoked_after =
            build_p256_crl_der("Arkhe Test TSA Root CA", &root_key, 6_500, 2, 6_000);
        let valid_before_rev_token = build_cms_token_custom(
            &imprint,
            304,
            5_000,
            CmsDigestAlg::Sha256,
            &ecdsa_alg,
            &sid,
            &[leaf_der],
            &[crl_revoked_after],
            |payload| {
                let sig: P256Signature = leaf_key.sign(payload);
                sig.to_der().as_bytes().to_vec()
            },
        );
        verify_rfc3161_cms_token(&valid_before_rev_token, &imprint, &[root_der])
            .expect("timestamp issued prior to revocationDate must verify");
    }

    #[test]
    fn rfc6960_ocsp_request_and_response_verification_covers_happy_and_rejection_paths() {
        let root_seed = [0x61u8; 32];
        let leaf_seed = [0x62u8; 32];
        let responder_seed = [0x63u8; 32];
        let not_before = 1_000u64;
        let not_after = 10_000u64;
        let gen_time = 5_000u64;

        let (root_der, leaf_der) = build_p256_tsa_chain_with_cdp_and_ocsp_from_seeds(
            &root_seed,
            &leaf_seed,
            not_before,
            not_after,
            None,
            Some("http://ocsp.arkhe.test/ocsp"),
        )
        .unwrap();

        // 1. OCSPRequest DER roundtrip and CertID extraction.
        let ocsp_req_der = build_ocsp_request_der(&leaf_der, &root_der).unwrap();
        let (alg_oid, name_hash, key_hash, serial_bytes) =
            parse_ocsp_request_first_cert_id(&ocsp_req_der).unwrap();
        assert_eq!(alg_oid, OID_SHA256);
        assert_eq!(name_hash.len(), 32);
        assert_eq!(key_hash.len(), 32);
        assert!(!serial_bytes.is_empty());

        // 2. Direct CA-signed OCSP response with good status verifies.
        let good_resp_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Good,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        verify_ocsp_response_for_cert_chain(
            &good_resp_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .expect("direct CA-signed OCSP response must verify");

        // 3. Delegated OCSP responder with id-kp-OCSPSigning EKU verifies.
        let root_key = P256SigningKey::from_bytes(&root_seed.into()).unwrap();
        let responder_key = P256SigningKey::from_bytes(&responder_seed.into()).unwrap();
        let responder_cert_der = build_p256_ocsp_responder_cert_der(
            77,
            "Arkhe Test OCSP Responder",
            "Arkhe TSA Root CA",
            not_before,
            not_after,
            responder_key.verifying_key(),
            &root_key,
            true,
        )
        .unwrap();
        let delegated_good_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &responder_seed,
            Some(&responder_cert_der),
            OcspTestCertStatus::Good,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        verify_ocsp_response_for_cert_chain(
            &delegated_good_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .expect("delegated OCSP responder with id-kp-OCSPSigning EKU must verify");

        // 4. Delegated OCSP responder missing id-kp-OCSPSigning EKU is rejected.
        let bad_responder_der = build_p256_ocsp_responder_cert_der(
            78,
            "Arkhe Test OCSP Responder No EKU",
            "Arkhe TSA Root CA",
            not_before,
            not_after,
            responder_key.verifying_key(),
            &root_key,
            false,
        )
        .unwrap();
        let bad_delegated_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &responder_seed,
            Some(&bad_responder_der),
            OcspTestCertStatus::Good,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &bad_delegated_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("id-kp-OCSPSigning") || err.contains("responder"),
            "expected delegated responder EKU error, got: {err}"
        );

        // 5. Tampered responder signature is rejected.
        let mut tampered = good_resp_der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(verify_ocsp_response_for_cert_chain(
            &tampered,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .is_err());

        // 6. Revoked at or before genTime is rejected; revoked strictly after genTime passes.
        let revoked_before_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Revoked(gen_time - 10),
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &revoked_before_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("revoked"),
            "expected revoked error, got: {err}"
        );

        let revoked_after_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Revoked(gen_time + 100),
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        verify_ocsp_response_for_cert_chain(
            &revoked_after_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .expect("revocation strictly after genTime must still verify");

        // 7. Unknown certStatus is rejected.
        let unknown_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Unknown,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &unknown_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("unknown"),
            "expected unknown status error, got: {err}"
        );

        // 8. Expired nextUpdate < genTime and future thisUpdate > genTime are rejected.
        let expired_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Good,
            gen_time - 3_600,
            gen_time - 3_600,
            Some(gen_time - 1),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &expired_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("expired") || err.contains("nextUpdate"),
            "expected expired/nextUpdate error, got: {err}"
        );

        let future_der = build_p256_ocsp_response_der(
            &leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Good,
            gen_time + 10,
            gen_time + 10,
            Some(gen_time + 3_600),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &future_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("thisUpdate") || err.contains("genTime"),
            "expected thisUpdate/genTime error, got: {err}"
        );

        // 9. Non-successful OCSP responseStatus (tryLater = 3) is rejected.
        let try_later_der = vec![0x30, 0x03, 0x0A, 0x01, 0x03];
        let err = verify_ocsp_response_for_cert_chain(
            &try_later_der,
            &[leaf_der.clone(), root_der.clone()],
            &[root_der.clone()],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("status") || err.contains("successful"),
            "expected responseStatus error, got: {err}"
        );

        // 10. CertID mismatch (response for a different leaf cert) is rejected.
        let other_leaf_seed = [0x64u8; 32];
        let other_leaf_key = P256SigningKey::from_bytes(&other_leaf_seed.into()).unwrap();
        let other_serial_leaf_der = build_p256_tsa_leaf_cert_der_with_cdp(
            99,
            "Arkhe Test TSA Signer Other",
            "Arkhe Test TSA Root CA",
            not_before,
            not_after,
            other_leaf_key.verifying_key(),
            &root_key,
            true,
            None,
            None,
        )
        .unwrap();
        let wrong_cert_resp_der = build_p256_ocsp_response_der(
            &other_serial_leaf_der,
            &root_der,
            &root_seed,
            None,
            OcspTestCertStatus::Good,
            gen_time,
            gen_time - 60,
            Some(gen_time + 3_600),
        )
        .unwrap();
        let err = verify_ocsp_response_for_cert_chain(
            &wrong_cert_resp_der,
            &[leaf_der, root_der.clone()],
            &[root_der],
            gen_time,
        )
        .unwrap_err();
        assert!(
            err.contains("CertID") || err.contains("match"),
            "expected CertID mismatch error, got: {err}"
        );
    }

    fn build_p256_ocsp_responder_cert_der(
        serial: u64,
        subject_cn: &str,
        issuer_cn: &str,
        not_before: u64,
        not_after: u64,
        subject_vk: &p256::ecdsa::VerifyingKey,
        issuer_sk: &P256SigningKey,
        include_ocsp_signing_eku: bool,
    ) -> Result<Vec<u8>, String> {
        use p256::ecdsa::signature::Signer as _;
        let mut extensions = Vec::new();
        if include_ocsp_signing_eku {
            let oid_der = OID_KP_OCSP_SIGNING.to_der().map_err(|e| e.to_string())?;
            let mut eku_seq = vec![0x30, oid_der.len() as u8];
            eku_seq.extend_from_slice(&oid_der);
            extensions.push(Extension {
                extn_id: ObjectIdentifier::new_unwrap("2.5.29.37"),
                critical: false,
                extn_value: OctetString::new(eku_seq).map_err(|e| e.to_string())?,
            });
        }
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: OID_EC_PUBLIC_KEY,
                parameters: Some(Any::encode_from(&OID_SECP256R1).map_err(|e| e.to_string())?),
            },
            subject_public_key: BitString::from_bytes(subject_vk.to_sec1_point(false).as_bytes())
                .map_err(|e| e.to_string())?,
        };
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&serial.to_be_bytes()).map_err(|e| e.to_string())?,
            signature: AlgorithmIdentifierOwned {
                oid: OID_ECDSA_WITH_SHA256,
                parameters: None,
            },
            issuer: Name::from_str(&format!("CN={issuer_cn}")).map_err(|e| e.to_string())?,
            validity: Validity {
                not_before: Time::UtcTime(
                    x509_cert::der::asn1::UtcTime::from_unix_duration(
                        core::time::Duration::from_secs(not_before),
                    )
                    .map_err(|e| e.to_string())?,
                ),
                not_after: Time::UtcTime(
                    x509_cert::der::asn1::UtcTime::from_unix_duration(
                        core::time::Duration::from_secs(not_after),
                    )
                    .map_err(|e| e.to_string())?,
                ),
            },
            subject: Name::from_str(&format!("CN={subject_cn}")).map_err(|e| e.to_string())?,
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: if extensions.is_empty() {
                None
            } else {
                Some(extensions)
            },
        };
        let tbs_der = tbs.to_der().map_err(|e| e.to_string())?;
        let sig: P256Signature = issuer_sk.sign(&tbs_der);
        let cert = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: OID_ECDSA_WITH_SHA256,
                parameters: None,
            },
            signature: BitString::from_bytes(sig.to_der().as_bytes()).map_err(|e| e.to_string())?,
        };
        cert.to_der().map_err(|e| e.to_string())
    }
}
