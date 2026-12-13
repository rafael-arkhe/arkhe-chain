//! Pure offline RFC 3161 CMS `TimeStampToken` (`SignedData`) parser, verifier,
//! and `TimeStampReq` / `TimeStampResp` DER codec.
//!
//! Performs zero network, filesystem, or wall-clock I/O. All certificate
//! validity checks are evaluated deterministically against the `TSTInfo.genTime`
//! embedded inside the signed timestamp token.

use const_oid::ObjectIdentifier;
use der::{referenced::OwnedToRef, Decode, Encode};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use num_bigint::BigUint;
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p384::ecdsa::{
    signature::Verifier as _, Signature as P384Signature, VerifyingKey as P384VerifyingKey,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::SubjectPublicKeyInfoRef;
use x509_cert::{
    ext::pkix::{BasicConstraints, KeyUsage, KeyUsages},
    Certificate,
};

const MAX_RFC3161_DER_BYTES: usize = 256 * 1024;
const MAX_CERT_CHAIN_LEN: usize = 8;
const MAX_CRLS_COUNT: usize = 16;
const MAX_REVOKED_ENTRIES: usize = 4096;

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
/// OID 1.3.101.112 (id-Ed25519)
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// OID 1.2.840.113549.1.1.1 (rsaEncryption)
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// OID 1.2.840.113549.1.1.11 (sha256WithRSAEncryption)
const OID_RSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
/// OID 1.2.840.113549.1.1.12 (sha384WithRSAEncryption)
const OID_RSA_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
/// OID 1.2.840.113549.1.1.13 (sha512WithRSAEncryption)
const OID_RSA_WITH_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
/// OID 2.5.29.14 (id-ce-subjectKeyIdentifier)
const OID_SUBJECT_KEY_IDENTIFIER: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
/// OID 2.5.29.19 (id-ce-basicConstraints)
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// OID 2.5.29.15 (id-ce-keyUsage)
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
/// OID 2.5.29.31 (id-ce-cRLDistributionPoints)
const OID_CRL_DISTRIBUTION_POINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
/// OID 2.5.29.37 (id-ce-extKeyUsage)
const OID_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// OID 1.3.6.1.5.5.7.3.8 (id-kp-timeStamping)
pub const OID_KP_TIME_STAMPING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// OID 1.3.6.1.5.5.7.1.1 (id-pe-authorityInfoAccess)
const OID_AUTHORITY_INFO_ACCESS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
/// OID 1.3.6.1.5.5.7.48.1 (id-ad-ocsp)
const OID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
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
enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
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

    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
        }
    }

    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
            Self::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

fn verify_rsa_pkcs1_v15(
    spki: SubjectPublicKeyInfoRef<'_>,
    hash_alg: HashAlg,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    if spki.algorithm.oid != OID_RSA_ENCRYPTION {
        return Err("signer SPKI is not rsaEncryption for RSA signature".into());
    }
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "malformed RSA public key bitstring".to_string())?;
    let seq = expect_tag(key_bytes, 0x30, "RSAPublicKey")?;
    if !seq.rest.is_empty() {
        return Err("trailing bytes in RSAPublicKey".into());
    }
    let n_tlv = expect_tag(seq.value, 0x02, "RSAPublicKey.modulus")?;
    let e_tlv = expect_tag(n_tlv.rest, 0x02, "RSAPublicKey.publicExponent")?;
    if !e_tlv.rest.is_empty() {
        return Err("trailing bytes after RSAPublicKey.publicExponent".into());
    }
    if n_tlv.value.is_empty() || e_tlv.value.is_empty() {
        return Err("empty RSA modulus or exponent".into());
    }
    if n_tlv.value[0] & 0x80 != 0 || e_tlv.value[0] & 0x80 != 0 {
        return Err("negative RSA modulus or exponent".into());
    }
    let n = BigUint::from_bytes_be(n_tlv.value);
    let e = BigUint::from_bytes_be(e_tlv.value);
    let mod_bits = n.bits();
    if !(2048..=8192).contains(&mod_bits) {
        return Err(format!(
            "RSA modulus size {mod_bits} bits outside allowed range [2048, 8192]"
        ));
    }
    if e < BigUint::from(3u32) || (&e & BigUint::from(1u32)) == BigUint::from(0u32) {
        return Err("invalid RSA public exponent".into());
    }
    let k = (mod_bits as usize).div_ceil(8);
    if signature_bytes.len() != k {
        return Err("RSA signature length does not match modulus length".into());
    }
    let s = BigUint::from_bytes_be(signature_bytes);
    if s >= n {
        return Err("RSA signature integer out of range".into());
    }
    let m = s.modpow(&e, &n);
    let m_bytes = m.to_bytes_be();
    if m_bytes.len() > k {
        return Err("RSA decrypted block exceeds modulus length".into());
    }
    let mut em = vec![0u8; k];
    em[k - m_bytes.len()..].copy_from_slice(&m_bytes);

    let digest = hash_alg.digest(message);
    let build_digest_info = |include_null: bool| -> Result<Vec<u8>, String> {
        let alg_id = encode_alg_id(&hash_alg.oid(), include_null)?;
        let mut body = alg_id;
        body.extend_from_slice(&encode_tlv(0x04, &digest));
        Ok(encode_tlv(0x30, &body))
    };

    let check_em = |di: &[u8]| -> bool {
        if k < di.len() + 11 {
            return false;
        }
        let ps_len = k - di.len() - 3;
        em[0] == 0x00
            && em[1] == 0x01
            && em[2..2 + ps_len].iter().all(|&b| b == 0xff)
            && em[2 + ps_len] == 0x00
            && em[3 + ps_len..] == *di
    };

    let di_with_null = build_digest_info(true)?;
    let di_without_null = build_digest_info(false)?;
    if check_em(&di_with_null) || check_em(&di_without_null) {
        Ok(())
    } else {
        Err("RSA PKCS#1 v1.5 signature verification failed".into())
    }
}

fn verify_sig_with_spki(
    sig_alg_oid: ObjectIdentifier,
    spki: SubjectPublicKeyInfoRef<'_>,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), String> {
    verify_sig_with_spki_and_digest(sig_alg_oid, None, spki, message, signature_bytes)
}

fn verify_sig_with_spki_and_digest(
    sig_alg_oid: ObjectIdentifier,
    cms_digest_alg: Option<HashAlg>,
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
    } else if sig_alg_oid == OID_ECDSA_WITH_SHA384 {
        if spki.algorithm.oid != OID_EC_PUBLIC_KEY {
            return Err("signer SPKI is not EC for ecdsa-with-SHA384".into());
        }
        let curve_oid: ObjectIdentifier = spki
            .algorithm
            .parameters
            .ok_or_else(|| "EC SPKI missing curve parameter".to_string())?
            .decode_as()
            .map_err(|_| "invalid EC curve OID".to_string())?;
        if curve_oid != OID_SECP384R1 {
            return Err("EC SPKI curve is not P-384 (secp384r1)".into());
        }
        let key_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or_else(|| "malformed EC public key bitstring".to_string())?;
        let vk = P384VerifyingKey::from_sec1_bytes(key_bytes)
            .map_err(|_| "invalid P-384 public key".to_string())?;
        let sig = P384Signature::from_der(signature_bytes)
            .or_else(|_| P384Signature::from_slice(signature_bytes))
            .map_err(|_| "malformed P-384 ECDSA signature".to_string())?;
        vk.verify(message, &sig)
            .map_err(|_| "ECDSA P-384 signature verification failed".to_string())
    } else if sig_alg_oid == OID_RSA_WITH_SHA256 {
        verify_rsa_pkcs1_v15(spki, HashAlg::Sha256, message, signature_bytes)
    } else if sig_alg_oid == OID_RSA_WITH_SHA384 {
        verify_rsa_pkcs1_v15(spki, HashAlg::Sha384, message, signature_bytes)
    } else if sig_alg_oid == OID_RSA_WITH_SHA512 {
        verify_rsa_pkcs1_v15(spki, HashAlg::Sha512, message, signature_bytes)
    } else if sig_alg_oid == OID_RSA_ENCRYPTION {
        let hash_alg = cms_digest_alg.ok_or_else(|| {
            "rsaEncryption signature algorithm requires CMS SignerInfo digestAlgorithm".to_string()
        })?;
        verify_rsa_pkcs1_v15(spki, hash_alg, message, signature_bytes)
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

fn parse_asn1_time_unix(tlv: Tlv<'_>) -> Result<u64, String> {
    match tlv.tag {
        0x18 => parse_generalized_time(tlv.value),
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 50-99 => 19xx, 00-49 => 20xx)
            let s = std::str::from_utf8(tlv.value).map_err(|_| "non-UTF8 UTCTime".to_string())?;
            if s.len() != 13 || !s.ends_with('Z') || !s[..12].bytes().all(|b| b.is_ascii_digit()) {
                return Err("malformed UTCTime".into());
            }
            let yy: u32 = s[0..2].parse().map_err(|_| "invalid UTCTime year")?;
            let century = if yy >= 50 { "19" } else { "20" };
            let full = format!("{century}{s}");
            parse_generalized_time(full.as_bytes())
        }
        _ => Err(format!("unexpected ASN.1 Time tag 0x{:02x}", tlv.tag)),
    }
}

fn canonical_serial_bytes(raw: &[u8]) -> &[u8] {
    let mut s = raw;
    while s.len() > 1 && s[0] == 0 {
        s = &s[1..];
    }
    s
}

struct ParsedCrl {
    tbs_der: Vec<u8>,
    issuer_der: Vec<u8>,
    sig_alg_oid: ObjectIdentifier,
    signature_bytes: Vec<u8>,
    revoked: Vec<(Vec<u8>, u64)>,
}

fn parse_crl_der(crl_der: &[u8]) -> Result<ParsedCrl, String> {
    if crl_der.is_empty() || crl_der.len() > MAX_RFC3161_DER_BYTES {
        return Err("X.509 CRL outside size bounds".into());
    }
    let outer = expect_tag(crl_der, 0x30, "CertificateList")?;
    if !outer.rest.is_empty() {
        return Err("trailing bytes after CertificateList".into());
    }
    let tbs = expect_tag(outer.value, 0x30, "TBSCertList")?;
    let sig_alg = expect_tag(tbs.rest, 0x30, "CertificateList.signatureAlgorithm")?;
    let sig_oid_tlv = expect_tag(
        sig_alg.value,
        0x06,
        "CertificateList.signatureAlgorithm.oid",
    )?;
    let sig_alg_oid = ObjectIdentifier::from_der(sig_oid_tlv.raw)
        .map_err(|_| "invalid CRL signatureAlgorithm OID")?;
    let sig_bits = expect_tag(sig_alg.rest, 0x03, "CertificateList.signatureValue")?;
    if sig_bits.value.is_empty() || sig_bits.value[0] != 0 {
        return Err("malformed CRL signatureValue bitstring".into());
    }
    let signature_bytes = sig_bits.value[1..].to_vec();

    // TBSCertList ::= SEQUENCE {
    //   version Version OPTIONAL,
    //   signature AlgorithmIdentifier,
    //   issuer Name,
    //   thisUpdate Time,
    //   nextUpdate Time OPTIONAL,
    //   revokedCertificates SEQUENCE OF ... OPTIONAL,
    //   crlExtensions [0] EXPLICIT Extensions OPTIONAL
    // }
    let mut cursor = tbs.value;
    if !cursor.is_empty() && cursor[0] == 0x02 {
        let ver = parse_tlv(cursor)?;
        cursor = ver.rest;
    }
    let _tbs_sig_alg = expect_tag(cursor, 0x30, "TBSCertList.signature")?;
    let issuer = expect_tag(_tbs_sig_alg.rest, 0x30, "TBSCertList.issuer")?;
    let this_update = parse_tlv(issuer.rest)?;
    let _this_update_unix = parse_asn1_time_unix(this_update)?;
    cursor = this_update.rest;
    if !cursor.is_empty() && (cursor[0] == 0x17 || cursor[0] == 0x18) {
        let next_update = parse_tlv(cursor)?;
        let _next_update_unix = parse_asn1_time_unix(next_update)?;
        cursor = next_update.rest;
    }

    let mut revoked = Vec::new();
    if !cursor.is_empty() && cursor[0] == 0x30 {
        let revoked_seq = parse_tlv(cursor)?;
        let mut r_cursor = revoked_seq.value;
        while !r_cursor.is_empty() {
            if revoked.len() >= MAX_REVOKED_ENTRIES {
                return Err("CRL revokedCertificates exceeds bounds".into());
            }
            let entry = expect_tag(r_cursor, 0x30, "revokedCertificate")?;
            let serial_tlv = expect_tag(entry.value, 0x02, "revokedCertificate.userCertificate")?;
            let rev_date_tlv = parse_tlv(serial_tlv.rest)?;
            let rev_unix = parse_asn1_time_unix(rev_date_tlv)?;
            revoked.push((canonical_serial_bytes(serial_tlv.value).to_vec(), rev_unix));
            r_cursor = entry.rest;
        }
    }

    Ok(ParsedCrl {
        tbs_der: tbs.raw.to_vec(),
        issuer_der: issuer.raw.to_vec(),
        sig_alg_oid,
        signature_bytes,
        revoked,
    })
}

fn check_tsa_eku(leaf: &Certificate) -> Result<(), String> {
    let Some(exts) = &leaf.tbs_certificate.extensions else {
        return Err("TSA leaf certificate missing ExtendedKeyUsage (id-kp-timeStamping)".into());
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_EXT_KEY_USAGE {
            let seq = expect_tag(ext.extn_value.as_bytes(), 0x30, "ExtendedKeyUsage")?;
            let mut cursor = seq.value;
            while !cursor.is_empty() {
                let oid_tlv = expect_tag(cursor, 0x06, "KeyPurposeId")?;
                let oid = ObjectIdentifier::from_der(oid_tlv.raw)
                    .map_err(|_| "invalid ExtendedKeyUsage OID")?;
                if oid == OID_KP_TIME_STAMPING {
                    return Ok(());
                }
                cursor = oid_tlv.rest;
            }
            return Err("TSA leaf certificate ExtendedKeyUsage lacks id-kp-timeStamping".into());
        }
    }
    Err("TSA leaf certificate missing ExtendedKeyUsage (id-kp-timeStamping)".into())
}

fn cert_subject_key_identifier(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    for ext in exts.iter() {
        if ext.extn_id == OID_SUBJECT_KEY_IDENTIFIER {
            if let Ok(oct) = expect_tag(ext.extn_value.as_bytes(), 0x04, "SubjectKeyIdentifier") {
                return Some(oct.value.to_vec());
            }
        }
    }
    None
}

fn match_signer_leaf_index(certs: &[Certificate], sid: Tlv<'_>) -> Result<usize, String> {
    match sid.tag {
        0x30 => {
            // IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber CertificateSerialNumber }
            let issuer_tlv = expect_tag(sid.value, 0x30, "IssuerAndSerialNumber.issuer")?;
            let serial_tlv =
                expect_tag(issuer_tlv.rest, 0x02, "IssuerAndSerialNumber.serialNumber")?;
            if !serial_tlv.rest.is_empty() {
                return Err("trailing bytes in IssuerAndSerialNumber".into());
            }
            let target_serial = canonical_serial_bytes(serial_tlv.value);
            for (idx, cert) in certs.iter().enumerate() {
                let cert_issuer_der = cert
                    .tbs_certificate
                    .issuer
                    .to_der()
                    .map_err(|_| "failed to encode cert issuer".to_string())?;
                let cert_serial =
                    canonical_serial_bytes(cert.tbs_certificate.serial_number.as_bytes());
                if cert_issuer_der == issuer_tlv.raw && cert_serial == target_serial {
                    return Ok(idx);
                }
            }
            Err("no CMS certificate matches SignerInfo.sid IssuerAndSerialNumber".into())
        }
        0x80 => {
            // [0] IMPLICIT SubjectKeyIdentifier
            for (idx, cert) in certs.iter().enumerate() {
                if cert_subject_key_identifier(cert).as_deref() == Some(sid.value) {
                    return Ok(idx);
                }
            }
            Err("no CMS certificate matches SignerInfo.sid SubjectKeyIdentifier".into())
        }
        other => Err(format!("unsupported SignerInfo.sid tag 0x{other:02x}")),
    }
}

fn order_chain_from_leaf(certs: &[Certificate], leaf_idx: usize) -> Vec<Certificate> {
    let mut ordered = Vec::with_capacity(certs.len());
    let mut used = vec![false; certs.len()];
    ordered.push(certs[leaf_idx].clone());
    used[leaf_idx] = true;

    while ordered.len() < certs.len() {
        let current = ordered.last().expect("non-empty");
        if current.tbs_certificate.issuer == current.tbs_certificate.subject {
            break;
        }
        let next_idx = certs.iter().enumerate().position(|(idx, candidate)| {
            !used[idx] && candidate.tbs_certificate.subject == current.tbs_certificate.issuer
        });
        let Some(idx) = next_idx else {
            break;
        };
        ordered.push(certs[idx].clone());
        used[idx] = true;
    }
    ordered
}

fn verify_crls_for_chain(
    ordered_chain: &[Certificate],
    pinned_roots_der: &[Vec<u8>],
    crls_der: &[Vec<u8>],
    gen_time: u64,
) -> Result<(), String> {
    if crls_der.is_empty() {
        return Ok(());
    }
    if crls_der.len() > MAX_CRLS_COUNT {
        return Err("CRL count exceeds bounds".into());
    }
    let mut issuer_pool: Vec<Certificate> = ordered_chain.to_vec();
    for root_der in pinned_roots_der {
        if let Ok(cert) = Certificate::from_der(root_der) {
            issuer_pool.push(cert);
        }
    }

    for crl_der in crls_der {
        let crl = parse_crl_der(crl_der)?;
        let mut verified_issuer = false;
        for candidate in &issuer_pool {
            let subj_der = candidate
                .tbs_certificate
                .subject
                .to_der()
                .map_err(|_| "failed to encode CRL issuer candidate subject".to_string())?;
            if subj_der != crl.issuer_der {
                continue;
            }
            // If issuer has KeyUsage, require CRLSign.
            if let Some(exts) = &candidate.tbs_certificate.extensions {
                let mut crl_sign_ok = true;
                for ext in exts.iter() {
                    if ext.extn_id == OID_KEY_USAGE {
                        if let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes()) {
                            if !ku.0.contains(KeyUsages::CRLSign) {
                                crl_sign_ok = false;
                            }
                        }
                    }
                }
                if !crl_sign_ok {
                    continue;
                }
            }
            if verify_sig_with_spki(
                crl.sig_alg_oid,
                candidate
                    .tbs_certificate
                    .subject_public_key_info
                    .owned_to_ref(),
                &crl.tbs_der,
                &crl.signature_bytes,
            )
            .is_ok()
            {
                verified_issuer = true;
                break;
            }
        }
        if !verified_issuer {
            return Err("embedded CRL signature failed verification against trusted CA".into());
        }

        for cert in ordered_chain {
            let cert_issuer_der = cert
                .tbs_certificate
                .issuer
                .to_der()
                .map_err(|_| "failed to encode cert issuer".to_string())?;
            if cert_issuer_der != crl.issuer_der {
                continue;
            }
            let cert_serial = canonical_serial_bytes(cert.tbs_certificate.serial_number.as_bytes());
            for (rev_serial, rev_time) in &crl.revoked {
                if rev_serial.as_slice() == cert_serial && *rev_time <= gen_time {
                    return Err(format!(
                        "TSA certificate serial {} revoked at {rev_time} (<= genTime {gen_time})",
                        hex::encode(cert_serial)
                    ));
                }
            }
        }
    }
    Ok(())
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
    let mut all_crls_der: Vec<Vec<u8>> = Vec::new();
    if !cursor.is_empty() && cursor[0] == 0xA1 {
        let crls_tlv = parse_tlv(cursor)?;
        let mut crl_cursor = crls_tlv.value;
        while !crl_cursor.is_empty() {
            if all_crls_der.len() >= MAX_CRLS_COUNT {
                return Err("CMS SignedData CRL set exceeds bounds".into());
            }
            let one = parse_tlv(crl_cursor)?;
            if one.tag == 0x30 {
                all_crls_der.push(one.raw.to_vec());
            }
            crl_cursor = one.rest;
        }
        cursor = crls_tlv.rest;
    }
    all_crls_der.extend(extra_crls_der.iter().cloned());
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
    let hash_alg = HashAlg::from_oid(digest_oid)?;

    let mut si_cursor = digest_alg.rest;
    let signed_payload: Vec<u8> = if !si_cursor.is_empty() && si_cursor[0] == 0xA0 {
        let attrs_tlv = parse_tlv(si_cursor)?;
        si_cursor = attrs_tlv.rest;

        // Verify required CMS signedAttrs: contentType == id-ct-TSTInfo and messageDigest == H(tst_info_der)
        let expected_econtent_digest = hash_alg.digest(tst_info_der);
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

    // Match SignerInfo.sid to the exact signer leaf certificate and order the chain.
    let leaf_idx = match_signer_leaf_index(&certs, sid)?;
    let ordered_chain = order_chain_from_leaf(&certs, leaf_idx);

    // Require id-kp-timeStamping EKU on the matched TSA leaf certificate.
    let leaf = &ordered_chain[0];
    check_tsa_eku(leaf)?;

    // Verify X.509 chain against pinned roots at gen_time.
    verify_x509_chain(&ordered_chain, pinned_root_certs_der, gen_time)?;

    // Evaluate embedded and collateral CRLs at TSTInfo.genTime.
    verify_crls_for_chain(
        &ordered_chain,
        pinned_root_certs_der,
        &all_crls_der,
        gen_time,
    )?;

    // Verify CMS signature using matched leaf TSA certificate's SPKI.
    verify_sig_with_spki_and_digest(
        sig_alg_oid,
        Some(hash_alg),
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
        let _ = parse_crl_der(crl)?;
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
    let leaf_der = build_p256_tsa_leaf_cert_der(
        2,
        "Arkhe TSA Signer",
        "Arkhe TSA Root CA",
        not_before_unix,
        not_after_unix,
        leaf_key.verifying_key(),
        &root_key,
        true,
        crl_dp_url,
    )?;
    Ok((root_der, leaf_der))
}

#[allow(clippy::too_many_arguments)]
fn build_p256_tsa_leaf_cert_der(
    serial: u8,
    subject_cn: &str,
    issuer_cn: &str,
    not_before_unix: u64,
    not_after_unix: u64,
    subject_verifying_key: &P256VerifyingKey,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    include_tsa_eku: bool,
    crl_dp_url: Option<&str>,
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
    let pub_bytes = subject_verifying_key.to_encoded_point(false);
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
        let eku_oid_der = OID_KP_TIME_STAMPING.to_der().map_err(|e| e.to_string())?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2pa::cose::build_p256_cert_der;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p384::ecdsa::SigningKey as P384SigningKey;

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
        let leaf_der = build_p256_tsa_leaf_cert_der(
            2,
            "Arkhe Test TSA Signer",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            leaf_key.verifying_key(),
            &root_key,
            true,
            Some("https://crl.arkhe.test/tsa.crl"),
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
    fn rfc3161_rejects_leaf_without_timestamping_eku() {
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
        let leaf_no_eku = build_p256_tsa_leaf_cert_der(
            2,
            "Arkhe No-EKU Signer",
            "Arkhe Test TSA Root CA",
            1_000,
            10_000,
            leaf_key.verifying_key(),
            &root_key,
            false,
            None,
        )
        .unwrap();
        let imprint = [0xCDu8; 32];
        let token_der =
            build_rfc3161_cms_token_der(&imprint, 10, 5_000, &leaf_key, &[leaf_no_eku]).unwrap();
        let err = verify_rfc3161_cms_token(&token_der, &imprint, &[root_der]).unwrap_err();
        assert!(
            err.contains("id-kp-timeStamping"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rfc3161_evaluates_embedded_crl_at_gen_time() {
        let root_seed = [0x11u8; 32];
        let leaf_seed = [0x22u8; 32];
        let (root_der, leaf_der) =
            build_p256_tsa_chain_from_seeds(&root_seed, &leaf_seed, 1_000, 10_000).unwrap();
        let imprint = [0xEFu8; 32];
        let token_der = build_rfc3161_cms_token_from_seed(
            &imprint,
            99,
            5_000,
            &leaf_seed,
            &[leaf_der.clone(), root_der.clone()],
        )
        .unwrap();

        // CRL revoking unrelated serial 77 -> passes.
        let clean_crl =
            build_p256_crl_der(&root_der, &root_seed, 4_000, 9_000, &[(77, 4_500)]).unwrap();
        let token_clean = embed_crls_in_cms_token(&token_der, &[clean_crl]).unwrap();
        verify_rfc3161_cms_token(&token_clean, &imprint, std::slice::from_ref(&root_der))
            .expect("clean CRL must pass");

        // CRL revoking leaf serial 2 AFTER genTime (6_000 > 5_000) -> passes.
        let future_rev_crl =
            build_p256_crl_der(&root_der, &root_seed, 6_100, 9_000, &[(2, 6_000)]).unwrap();
        let token_future_rev = embed_crls_in_cms_token(&token_der, &[future_rev_crl]).unwrap();
        verify_rfc3161_cms_token(&token_future_rev, &imprint, std::slice::from_ref(&root_der))
            .expect("revocation after genTime must pass");

        // CRL revoking leaf serial 2 AT/BEFORE genTime (4_999 <= 5_000) -> REJECTED.
        let revoked_crl =
            build_p256_crl_der(&root_der, &root_seed, 4_999, 9_000, &[(2, 4_999)]).unwrap();
        let token_revoked = embed_crls_in_cms_token(&token_der, &[revoked_crl.clone()]).unwrap();
        let err =
            verify_rfc3161_cms_token(&token_revoked, &imprint, std::slice::from_ref(&root_der))
                .unwrap_err();
        assert!(err.contains("revoked"), "unexpected error: {err}");

        // External collateral CRL also rejects.
        assert!(verify_rfc3161_cms_token_with_crls(
            &token_der,
            &imprint,
            std::slice::from_ref(&root_der),
            &[revoked_crl],
        )
        .is_err());

        // Tampered CRL signature rejected.
        let mut bad_crl = build_p256_crl_der(&root_der, &root_seed, 4_000, 9_000, &[]).unwrap();
        let last = bad_crl.len() - 1;
        bad_crl[last] ^= 0xff;
        assert!(
            verify_rfc3161_cms_token_with_crls(&token_der, &imprint, &[root_der], &[bad_crl],)
                .is_err()
        );
    }

    #[test]
    fn rfc3161_matches_signer_sid_regardless_of_cert_order_and_supports_ski() {
        let (root_der, leaf_der, leaf_key) = test_tsa_chain();
        let imprint = [0x42u8; 32];
        // Build token with certs in [root, leaf] order so leaf is NOT at index 0!
        let leaf_cert = Certificate::from_der(&leaf_der).unwrap();
        let tst_info_der = build_tst_info_der(&imprint, 11, 5_000).unwrap();
        let ct_oid_der = OID_CONTENT_TYPE.to_der().unwrap();
        let tst_oid_der = OID_CT_TST_INFO.to_der().unwrap();
        let mut attr_ct_body = ct_oid_der;
        attr_ct_body.extend_from_slice(&encode_tlv(0x31, &tst_oid_der));
        let attr_ct = encode_tlv(0x30, &attr_ct_body);
        let md_oid_der = OID_MESSAGE_DIGEST.to_der().unwrap();
        let tst_digest: [u8; 32] = Sha256::digest(&tst_info_der).into();
        let mut attr_md_body = md_oid_der;
        attr_md_body.extend_from_slice(&encode_tlv(0x31, &encode_tlv(0x04, &tst_digest)));
        let attr_md = encode_tlv(0x30, &attr_md_body);
        let mut attrs_inner = Vec::new();
        attrs_inner.extend_from_slice(&attr_ct);
        attrs_inner.extend_from_slice(&attr_md);
        let signed_attrs_for_sig = encode_tlv(0x31, &attrs_inner);
        use p256::ecdsa::signature::Signer as _;
        let sig: P256Signature = leaf_key.sign(&signed_attrs_for_sig);

        // Use [0] SubjectKeyIdentifier sid with reversed cert order [root_der, leaf_der]
        let ski = cert_subject_key_identifier(&leaf_cert).unwrap();
        let sid_ski = encode_tlv(0x80, &ski);
        let sha256_alg = encode_alg_id(&OID_SHA256, true).unwrap();
        let ecdsa_alg = encode_alg_id(&OID_ECDSA_WITH_SHA256, false).unwrap();
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&encode_integer_u64(3));
        si_body.extend_from_slice(&sid_ski);
        si_body.extend_from_slice(&sha256_alg);
        si_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
        si_body.extend_from_slice(&ecdsa_alg);
        si_body.extend_from_slice(&encode_tlv(0x04, sig.to_der().as_bytes()));
        let signer_info = encode_tlv(0x30, &si_body);

        let mut eci_body = tst_oid_der;
        eci_body.extend_from_slice(&encode_tlv(0xA0, &encode_tlv(0x04, &tst_info_der)));
        let eci = encode_tlv(0x30, &eci_body);
        let mut certs_inner = Vec::new();
        certs_inner.extend_from_slice(&root_der);
        certs_inner.extend_from_slice(&leaf_der);
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&encode_integer_u64(3));
        sd_body.extend_from_slice(&encode_tlv(0x31, &sha256_alg));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&encode_tlv(0xA0, &certs_inner));
        sd_body.extend_from_slice(&encode_tlv(0x31, &signer_info));
        let signed_data = encode_tlv(0x30, &sd_body);
        let mut ci_body = OID_SIGNED_DATA.to_der().unwrap();
        ci_body.extend_from_slice(&encode_tlv(0xA0, &signed_data));
        let token = encode_tlv(0x30, &ci_body);

        let verified =
            verify_rfc3161_cms_token(&token, &imprint, std::slice::from_ref(&root_der)).unwrap();
        assert_eq!(verified.gen_time, 5_000);

        // Wrong SKI sid must be rejected.
        let bad_sid = encode_tlv(0x80, &[0x99u8; 20]);
        let mut bad_si_body = Vec::new();
        bad_si_body.extend_from_slice(&encode_integer_u64(3));
        bad_si_body.extend_from_slice(&bad_sid);
        bad_si_body.extend_from_slice(&sha256_alg);
        bad_si_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
        bad_si_body.extend_from_slice(&ecdsa_alg);
        bad_si_body.extend_from_slice(&encode_tlv(0x04, sig.to_der().as_bytes()));
        let bad_si = encode_tlv(0x30, &bad_si_body);
        let mut bad_sd_body = Vec::new();
        bad_sd_body.extend_from_slice(&encode_integer_u64(3));
        bad_sd_body.extend_from_slice(&encode_tlv(0x31, &sha256_alg));
        bad_sd_body.extend_from_slice(&eci);
        bad_sd_body.extend_from_slice(&encode_tlv(0xA0, &certs_inner));
        bad_sd_body.extend_from_slice(&encode_tlv(0x31, &bad_si));
        let bad_sd = encode_tlv(0x30, &bad_sd_body);
        let mut bad_ci_body = OID_SIGNED_DATA.to_der().unwrap();
        bad_ci_body.extend_from_slice(&encode_tlv(0xA0, &bad_sd));
        let bad_token = encode_tlv(0x30, &bad_ci_body);
        assert!(verify_rfc3161_cms_token(&bad_token, &imprint, &[root_der]).is_err());
    }

    #[test]
    fn rfc3161_verifies_p384_tsa_chain_and_cms_token() {
        use der::asn1::{BitString, OctetString};
        use der::{Any, DateTime};
        use p384::ecdsa::signature::Signer as _;
        use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
        use std::str::FromStr;
        use x509_cert::{
            ext::Extension,
            name::Name,
            serial_number::SerialNumber,
            time::{Time, Validity},
            TbsCertificate, Version,
        };

        let root_key = P384SigningKey::from_bytes(&[0x15u8; 48].into()).unwrap();
        let leaf_key = P384SigningKey::from_bytes(&[0x25u8; 48].into()).unwrap();

        let make_p384_cert = |serial: u8,
                              subj_cn: &str,
                              iss_cn: &str,
                              vk: &P384VerifyingKey,
                              issuer_sk: &P384SigningKey,
                              is_ca: bool|
         -> Vec<u8> {
            let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(1_000)).unwrap();
            let na = DateTime::from_unix_duration(core::time::Duration::from_secs(10_000)).unwrap();
            let spki = SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: OID_EC_PUBLIC_KEY,
                    parameters: Some(Any::encode_from(&OID_SECP384R1).unwrap()),
                },
                subject_public_key: BitString::from_bytes(vk.to_sec1_point(false).as_bytes())
                    .unwrap(),
            };
            let mut exts = vec![
                Extension {
                    extn_id: OID_BASIC_CONSTRAINTS,
                    critical: true,
                    extn_value: OctetString::new(
                        BasicConstraints {
                            ca: is_ca,
                            path_len_constraint: None,
                        }
                        .to_der()
                        .unwrap(),
                    )
                    .unwrap(),
                },
                Extension {
                    extn_id: OID_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(
                        KeyUsage(if is_ca {
                            KeyUsages::KeyCertSign | KeyUsages::CRLSign
                        } else {
                            KeyUsages::DigitalSignature.into()
                        })
                        .to_der()
                        .unwrap(),
                    )
                    .unwrap(),
                },
            ];
            if !is_ca {
                let eku_der = encode_tlv(0x30, &OID_KP_TIME_STAMPING.to_der().unwrap());
                exts.push(Extension {
                    extn_id: OID_EXT_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(eku_der).unwrap(),
                });
            }
            let sig_alg = AlgorithmIdentifierOwned {
                oid: OID_ECDSA_WITH_SHA384,
                parameters: None,
            };
            let tbs = TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[serial]).unwrap(),
                signature: sig_alg.clone(),
                issuer: Name::from_str(&format!("CN={iss_cn}")).unwrap(),
                validity: Validity {
                    not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
                    not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
                },
                subject: Name::from_str(&format!("CN={subj_cn}")).unwrap(),
                subject_public_key_info: spki,
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(exts),
            };
            let tbs_der = tbs.to_der().unwrap();
            let sig: P384Signature = issuer_sk.sign(&tbs_der);
            Certificate {
                tbs_certificate: tbs,
                signature_algorithm: sig_alg,
                signature: BitString::from_bytes(sig.to_der().as_bytes()).unwrap(),
            }
            .to_der()
            .unwrap()
        };

        let root_der = make_p384_cert(
            1,
            "Arkhe P384 TSA Root",
            "Arkhe P384 TSA Root",
            root_key.verifying_key(),
            &root_key,
            true,
        );
        let leaf_der = make_p384_cert(
            2,
            "Arkhe P384 TSA Signer",
            "Arkhe P384 TSA Root",
            leaf_key.verifying_key(),
            &root_key,
            false,
        );
        let leaf = Certificate::from_der(&leaf_der).unwrap();
        let imprint = [0x38u8; 32];
        let tst_info_der = build_tst_info_der(&imprint, 384, 5_000).unwrap();

        let ct_oid_der = OID_CONTENT_TYPE.to_der().unwrap();
        let tst_oid_der = OID_CT_TST_INFO.to_der().unwrap();
        let mut attr_ct_body = ct_oid_der;
        attr_ct_body.extend_from_slice(&encode_tlv(0x31, &tst_oid_der));
        let attr_ct = encode_tlv(0x30, &attr_ct_body);

        let md_oid_der = OID_MESSAGE_DIGEST.to_der().unwrap();
        let tst_digest = Sha384::digest(&tst_info_der);
        let mut attr_md_body = md_oid_der;
        attr_md_body.extend_from_slice(&encode_tlv(0x31, &encode_tlv(0x04, &tst_digest)));
        let attr_md = encode_tlv(0x30, &attr_md_body);

        let mut attrs_inner = Vec::new();
        attrs_inner.extend_from_slice(&attr_ct);
        attrs_inner.extend_from_slice(&attr_md);
        let signed_attrs_for_sig = encode_tlv(0x31, &attrs_inner);
        let sig: P384Signature = leaf_key.sign(&signed_attrs_for_sig);

        let mut ias_body = leaf.tbs_certificate.issuer.to_der().unwrap();
        ias_body.extend_from_slice(&leaf.tbs_certificate.serial_number.to_der().unwrap());
        let sid = encode_tlv(0x30, &ias_body);

        let sha384_alg = encode_alg_id(&OID_SHA384, true).unwrap();
        let ecdsa384_alg = encode_alg_id(&OID_ECDSA_WITH_SHA384, false).unwrap();
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&encode_integer_u64(1));
        si_body.extend_from_slice(&sid);
        si_body.extend_from_slice(&sha384_alg);
        si_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
        si_body.extend_from_slice(&ecdsa384_alg);
        si_body.extend_from_slice(&encode_tlv(0x04, sig.to_der().as_bytes()));
        let signer_info = encode_tlv(0x30, &si_body);

        let mut eci_body = tst_oid_der;
        eci_body.extend_from_slice(&encode_tlv(0xA0, &encode_tlv(0x04, &tst_info_der)));
        let eci = encode_tlv(0x30, &eci_body);
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&encode_integer_u64(3));
        sd_body.extend_from_slice(&encode_tlv(0x31, &sha384_alg));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&encode_tlv(0xA0, &leaf_der));
        sd_body.extend_from_slice(&encode_tlv(0x31, &signer_info));
        let signed_data = encode_tlv(0x30, &sd_body);
        let mut ci_body = OID_SIGNED_DATA.to_der().unwrap();
        ci_body.extend_from_slice(&encode_tlv(0xA0, &signed_data));
        let token = encode_tlv(0x30, &ci_body);

        let verified = verify_rfc3161_cms_token(&token, &imprint, &[root_der]).unwrap();
        assert_eq!(verified.gen_time, 5_000);
        assert_eq!(verified.message_imprint, imprint);
    }

    #[test]
    fn rfc3161_verifies_rsa2048_pkcs1_v15_signature_and_rejects_tampering() {
        // Construct a valid 2048-bit RSA keypair from two deterministic 1024-bit primes
        // (p = 2^1023 + 1155, q = 2^1023 + 1509; verified probable primes) so we can sign
        // and verify real 2048-bit RSA PKCS#1 v1.5 CMS tokens offline with zero external deps.
        fn mod_inverse(e: &BigUint, phi: &BigUint) -> BigUint {
            // Extended Euclidean algorithm using signed big integers via two-part representation
            let mut r0 = phi.clone();
            let mut r1 = e.clone();
            let mut t0_neg = false;
            let mut t0 = BigUint::from(0u32);
            let mut t1_neg = false;
            let mut t1 = BigUint::from(1u32);
            while r1 != BigUint::from(0u32) {
                let q = &r0 / &r1;
                let r2 = &r0 - &q * &r1;
                r0 = r1;
                r1 = r2;
                let qt1 = &q * &t1;
                // t2 = t0 - q * t1
                let (t2_neg, t2) = match (t0_neg, t1_neg) {
                    (false, false) => {
                        if t0 >= qt1 {
                            (false, &t0 - &qt1)
                        } else {
                            (true, &qt1 - &t0)
                        }
                    }
                    (true, true) => {
                        if qt1 >= t0 {
                            (false, &qt1 - &t0)
                        } else {
                            (true, &t0 - &qt1)
                        }
                    }
                    (false, true) => (false, &t0 + &qt1),
                    (true, false) => (true, &t0 + &qt1),
                };
                t0_neg = t1_neg;
                t0 = t1;
                t1_neg = t2_neg;
                t1 = t2;
            }
            if t0_neg {
                phi - (t0 % phi)
            } else {
                t0 % phi
            }
        }

        fn is_probable_prime(n: &BigUint) -> bool {
            let one = BigUint::from(1u32);
            let two = BigUint::from(2u32);
            let n_minus_1 = n - &one;
            let mut d = n_minus_1.clone();
            let mut s = 0u32;
            while (&d & &one) == BigUint::from(0u32) {
                d >>= 1;
                s += 1;
            }
            for &a_u32 in &[2u32, 3, 5, 7, 11, 13, 17, 19, 23] {
                let a = BigUint::from(a_u32);
                let mut x = a.modpow(&d, n);
                if x == one || x == n_minus_1 {
                    continue;
                }
                let mut composite = true;
                for _ in 1..s {
                    x = x.modpow(&two, n);
                    if x == n_minus_1 {
                        composite = false;
                        break;
                    }
                }
                if composite {
                    return false;
                }
            }
            true
        }

        fn next_prime(mut cand: BigUint) -> BigUint {
            let two = BigUint::from(2u32);
            if (&cand & BigUint::from(1u32)) == BigUint::from(0u32) {
                cand += 1u32;
            }
            while !is_probable_prime(&cand) {
                cand += &two;
            }
            cand
        }

        let base = BigUint::from(3u32) << 1022;
        let p = next_prime(&base + BigUint::from(0x1001u32));
        let q = next_prime(&base + BigUint::from(0x5001u32));
        let n = &p * &q;
        assert!(n.bits() >= 2048);
        let phi = (&p - 1u32) * (&q - 1u32);
        let e = BigUint::from(65537u32);
        let d = mod_inverse(&e, &phi);

        let rsa_sign_sha256 = |msg: &[u8]| -> Vec<u8> {
            let k = (n.bits() as usize).div_ceil(8);
            let digest: [u8; 32] = Sha256::digest(msg).into();
            let mut di_body = encode_alg_id(&OID_SHA256, true).unwrap();
            di_body.extend_from_slice(&encode_tlv(0x04, &digest));
            let di = encode_tlv(0x30, &di_body);
            let ps_len = k - di.len() - 3;
            let mut em = Vec::with_capacity(k);
            em.push(0x00);
            em.push(0x01);
            em.extend(std::iter::repeat_n(0xff, ps_len));
            em.push(0x00);
            em.extend_from_slice(&di);
            let m = BigUint::from_bytes_be(&em);
            let s = m.modpow(&d, &n).to_bytes_be();
            let mut out = vec![0u8; k];
            out[k - s.len()..].copy_from_slice(&s);
            out
        };

        let encode_biguint_der = |v: &BigUint| -> Vec<u8> {
            let mut bytes = v.to_bytes_be();
            if bytes[0] & 0x80 != 0 {
                bytes.insert(0, 0x00);
            }
            encode_tlv(0x02, &bytes)
        };
        let mut rsa_pub_body = encode_biguint_der(&n);
        rsa_pub_body.extend_from_slice(&encode_biguint_der(&e));
        let rsa_pub_der = encode_tlv(0x30, &rsa_pub_body);

        use der::asn1::{BitString, OctetString};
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

        let make_rsa_cert = |serial: u8, subj_cn: &str, iss_cn: &str, is_ca: bool| -> Vec<u8> {
            let nb = DateTime::from_unix_duration(core::time::Duration::from_secs(1_000)).unwrap();
            let na = DateTime::from_unix_duration(core::time::Duration::from_secs(10_000)).unwrap();
            let spki = SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: OID_RSA_ENCRYPTION,
                    parameters: Some(Any::null()),
                },
                subject_public_key: BitString::from_bytes(&rsa_pub_der).unwrap(),
            };
            let mut exts = vec![
                Extension {
                    extn_id: OID_BASIC_CONSTRAINTS,
                    critical: true,
                    extn_value: OctetString::new(
                        BasicConstraints {
                            ca: is_ca,
                            path_len_constraint: None,
                        }
                        .to_der()
                        .unwrap(),
                    )
                    .unwrap(),
                },
                Extension {
                    extn_id: OID_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(
                        KeyUsage(if is_ca {
                            KeyUsages::KeyCertSign | KeyUsages::CRLSign
                        } else {
                            KeyUsages::DigitalSignature.into()
                        })
                        .to_der()
                        .unwrap(),
                    )
                    .unwrap(),
                },
            ];
            if !is_ca {
                let eku_der = encode_tlv(0x30, &OID_KP_TIME_STAMPING.to_der().unwrap());
                exts.push(Extension {
                    extn_id: OID_EXT_KEY_USAGE,
                    critical: true,
                    extn_value: OctetString::new(eku_der).unwrap(),
                });
            }
            let sig_alg = AlgorithmIdentifierOwned {
                oid: OID_RSA_WITH_SHA256,
                parameters: Some(Any::null()),
            };
            let tbs = TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[serial]).unwrap(),
                signature: sig_alg.clone(),
                issuer: Name::from_str(&format!("CN={iss_cn}")).unwrap(),
                validity: Validity {
                    not_before: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(nb)),
                    not_after: Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(na)),
                },
                subject: Name::from_str(&format!("CN={subj_cn}")).unwrap(),
                subject_public_key_info: spki,
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(exts),
            };
            let tbs_der = tbs.to_der().unwrap();
            let sig = rsa_sign_sha256(&tbs_der);
            Certificate {
                tbs_certificate: tbs,
                signature_algorithm: sig_alg,
                signature: BitString::from_bytes(&sig).unwrap(),
            }
            .to_der()
            .unwrap()
        };

        let root_der = make_rsa_cert(1, "Arkhe RSA TSA Root", "Arkhe RSA TSA Root", true);
        let leaf_der = make_rsa_cert(2, "Arkhe RSA TSA Signer", "Arkhe RSA TSA Root", false);
        let leaf = Certificate::from_der(&leaf_der).unwrap();

        let imprint = [0x77u8; 32];
        let tst_info_der = build_tst_info_der(&imprint, 2048, 5_000).unwrap();
        let ct_oid_der = OID_CONTENT_TYPE.to_der().unwrap();
        let tst_oid_der = OID_CT_TST_INFO.to_der().unwrap();
        let mut attr_ct_body = ct_oid_der;
        attr_ct_body.extend_from_slice(&encode_tlv(0x31, &tst_oid_der));
        let attr_ct = encode_tlv(0x30, &attr_ct_body);
        let md_oid_der = OID_MESSAGE_DIGEST.to_der().unwrap();
        let tst_digest: [u8; 32] = Sha256::digest(&tst_info_der).into();
        let mut attr_md_body = md_oid_der;
        attr_md_body.extend_from_slice(&encode_tlv(0x31, &encode_tlv(0x04, &tst_digest)));
        let attr_md = encode_tlv(0x30, &attr_md_body);
        let mut attrs_inner = Vec::new();
        attrs_inner.extend_from_slice(&attr_ct);
        attrs_inner.extend_from_slice(&attr_md);
        let signed_attrs_for_sig = encode_tlv(0x31, &attrs_inner);
        let sig = rsa_sign_sha256(&signed_attrs_for_sig);

        let mut ias_body = leaf.tbs_certificate.issuer.to_der().unwrap();
        ias_body.extend_from_slice(&leaf.tbs_certificate.serial_number.to_der().unwrap());
        let sid = encode_tlv(0x30, &ias_body);

        let sha256_alg = encode_alg_id(&OID_SHA256, true).unwrap();
        // Public TSAs commonly emit rsaEncryption (1.2.840.113549.1.1.1) in CMS SignerInfo.
        let rsa_cms_alg = encode_alg_id(&OID_RSA_ENCRYPTION, true).unwrap();
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&encode_integer_u64(1));
        si_body.extend_from_slice(&sid);
        si_body.extend_from_slice(&sha256_alg);
        si_body.extend_from_slice(&encode_tlv(0xA0, &attrs_inner));
        si_body.extend_from_slice(&rsa_cms_alg);
        si_body.extend_from_slice(&encode_tlv(0x04, &sig));
        let signer_info = encode_tlv(0x30, &si_body);

        let mut eci_body = tst_oid_der;
        eci_body.extend_from_slice(&encode_tlv(0xA0, &encode_tlv(0x04, &tst_info_der)));
        let eci = encode_tlv(0x30, &eci_body);
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&encode_integer_u64(3));
        sd_body.extend_from_slice(&encode_tlv(0x31, &sha256_alg));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&encode_tlv(0xA0, &leaf_der));
        sd_body.extend_from_slice(&encode_tlv(0x31, &signer_info));
        let signed_data = encode_tlv(0x30, &sd_body);
        let mut ci_body = OID_SIGNED_DATA.to_der().unwrap();
        ci_body.extend_from_slice(&encode_tlv(0xA0, &signed_data));
        let token = encode_tlv(0x30, &ci_body);

        let verified =
            verify_rfc3161_cms_token(&token, &imprint, std::slice::from_ref(&root_der)).unwrap();
        assert_eq!(verified.gen_time, 5_000);
        assert_eq!(verified.message_imprint, imprint);

        // Tampered RSA signature rejected.
        let mut bad_token = token;
        let last = bad_token.len() - 1;
        bad_token[last] ^= 0x01;
        assert!(verify_rfc3161_cms_token(&bad_token, &imprint, &[root_der]).is_err());
    }
}
