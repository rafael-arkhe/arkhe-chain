//! Native X.509 ICP-Brasil certificate validation and CRL/OCSP revocation verification.
//!
//! All parsing, cryptographic chain validation, key-usage segregation, and
//! revocation freshness checks fail closed.

use crate::certificates::{
    Environment, NativeCertificateError as CertificateError, Purpose, Registration,
    RevocationCheckInput, RevocationChecker, RevocationDecision,
};
use const_oid::db::rfc5280::{
    ID_AD_OCSP, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS,
    ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME, ID_KP_CLIENT_AUTH,
    ID_KP_OCSP_SIGNING, ID_PE_AUTHORITY_INFO_ACCESS,
};
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, SHA_256_WITH_RSA_ENCRYPTION,
    SHA_384_WITH_RSA_ENCRYPTION, SHA_512_WITH_RSA_ENCRYPTION,
};
use const_oid::ObjectIdentifier;
use der::asn1::OctetString;
use der::{Decode, DecodePem, Encode, Tag, Tagged};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use signature::Verifier;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use x509_cert::crl::CertificateList;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AuthorityInfoAccessSyntax, BasicConstraints, CertificatePolicies, CrlDistributionPoints,
    ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_cert::time::Time;
use x509_cert::Certificate;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus,
    Request as OcspSingleRequest, TbsRequest as OcspTbsRequest, Version as OcspVersion,
};

/// Default ICP-Brasil certificate policy OID prefix (`2.16.76.1.`, ITI/ICP-Brasil arc).
pub const ICP_BRASIL_POLICY_OID_PREFIX: &str = "2.16.76.1.";

/// ICP-Brasil Subject Alternative Name `otherName` OID for legal-entity CNPJ (`2.16.76.1.3.3`).
pub const ICP_BRASIL_CNPJ_OTHER_NAME_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.76.1.3.3");

/// X.520 Common Name (`CN`) attribute OID (`2.5.4.3`).
const ID_AT_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

/// Official ITI ICP-Brasil AC-Raiz root CA PEM certificates (`v5`, `v10`, `v11`, `v12`).
pub const BUNDLED_ICP_BRASIL_ROOT_PEMS: &[&str] = &[
    include_str!("../certs/ICP-Brasilv5.pem"),
    include_str!("../certs/ICP-Brasilv10.pem"),
    include_str!("../certs/ICP-Brasilv11.pem"),
    include_str!("../certs/ICP-Brasilv12.pem"),
];

/// Concatenated PEM bundle of official ITI ICP-Brasil AC-Raiz root CA certificates.
pub const BUNDLED_ICP_BRASIL_ROOTS_PEM: &str = concat!(
    include_str!("../certs/ICP-Brasilv5.pem"),
    "\n",
    include_str!("../certs/ICP-Brasilv10.pem"),
    "\n",
    include_str!("../certs/ICP-Brasilv11.pem"),
    "\n",
    include_str!("../certs/ICP-Brasilv12.pem"),
);

const MAX_PEM_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// `id-pkix-ocsp-basic` OID (`1.3.6.1.5.5.7.48.1.1`).
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
/// `id-sha1` OID (`1.3.14.3.2.26`).
const ID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
/// `id-sha256` OID (`2.16.840.1.101.3.4.2.1`).
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

/// Policy controls for ICP-Brasil Pix certificate verification.
#[derive(Debug, Clone)]
pub struct IcpBrasilPolicy {
    /// Required policy OID prefix in the leaf certificate's `CertificatePolicies` extension.
    /// Defaults to `"2.16.76.1."` (ICP-Brasil arc).
    pub required_policy_oid_prefix: Option<String>,
    /// Enforces strict BCB Informe SPI 007/2026 segregation between CERTPIC and CERTPIA
    /// Key Usage and Extended Key Usage extensions.
    pub strict_purpose_segregation: bool,
    /// Maximum intermediate chain depth allowed between leaf and pinned root.
    pub max_chain_depth: usize,
}

impl Default for IcpBrasilPolicy {
    fn default() -> Self {
        Self {
            required_policy_oid_prefix: Some(ICP_BRASIL_POLICY_OID_PREFIX.to_string()),
            strict_purpose_segregation: true,
            max_chain_depth: 6,
        }
    }
}

/// Parsed certificate along with its canonical DER encoding.
#[derive(Debug, Clone)]
pub struct ParsedCertificate {
    pub cert: Certificate,
    pub der: Vec<u8>,
}

/// Parses a single X.509 certificate from either PEM or DER bytes.
/// Fails closed on empty, truncated, trailing-garbage, or malformed inputs.
pub fn parse_certificate(input: &[u8]) -> Result<ParsedCertificate, CertificateError> {
    let trimmed = trim_ascii_whitespace(input);
    if trimmed.is_empty() {
        return Err(CertificateError::ParseError(
            "empty certificate input".into(),
        ));
    }
    let cert = if trimmed.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(trimmed)
            .map_err(|err| CertificateError::ParseError(format!("invalid PEM UTF-8: {err}")))?;
        Certificate::from_pem(text)
            .map_err(|err| CertificateError::ParseError(format!("invalid PEM X.509: {err}")))?
    } else {
        Certificate::from_der(input)
            .map_err(|err| CertificateError::ParseError(format!("invalid DER X.509: {err}")))?
    };
    let der = cert
        .to_der()
        .map_err(|err| CertificateError::ParseError(format!("re-encode DER: {err}")))?;
    Ok(ParsedCertificate { cert, der })
}

pub fn certificate_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

pub fn public_key_sha256(cert: &Certificate) -> Result<[u8; 32], CertificateError> {
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|err| CertificateError::ParseError(format!("encode SPKI DER: {err}")))?;
    Ok(Sha256::digest(&spki_der).into())
}

pub fn extract_validity_timestamps(cert: &Certificate) -> Result<(u64, u64), CertificateError> {
    let valid_from = time_to_unix(&cert.tbs_certificate.validity.not_before)?;
    let valid_until = time_to_unix(&cert.tbs_certificate.validity.not_after)?;
    if valid_from >= valid_until {
        return Err(CertificateError::ParseError(
            "certificate notBefore >= notAfter".into(),
        ));
    }
    Ok((valid_from, valid_until))
}

/// Parses one or more X.509 certificates from a PEM bundle (ignoring `#` comments
/// and blank lines between PEM blocks). Fails closed on malformed blocks or empty bundles.
pub fn parse_pem_certificates(input: &[u8]) -> Result<Vec<ParsedCertificate>, CertificateError> {
    let text = std::str::from_utf8(input)
        .map_err(|err| CertificateError::ParseError(format!("invalid PEM bundle UTF-8: {err}")))?;
    let mut certs = Vec::new();
    let mut current: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            if current.is_some() {
                return Err(CertificateError::ParseError(
                    "nested BEGIN CERTIFICATE in PEM bundle".into(),
                ));
            }
            let mut block = String::from(trimmed);
            block.push('\n');
            current = Some(block);
        } else if trimmed == "-----END CERTIFICATE-----" {
            let mut block = current.take().ok_or_else(|| {
                CertificateError::ParseError(
                    "unexpected END CERTIFICATE without BEGIN CERTIFICATE".into(),
                )
            })?;
            block.push_str(trimmed);
            block.push('\n');
            certs.push(parse_certificate(block.as_bytes())?);
        } else if let Some(block) = current.as_mut() {
            block.push_str(trimmed);
            block.push('\n');
        }
    }

    if current.is_some() {
        return Err(CertificateError::ParseError(
            "unterminated CERTIFICATE block in PEM bundle".into(),
        ));
    }
    Ok(certs)
}

/// Operator-pinned ICP-Brasil root and intermediate CA certificates.
#[derive(Debug, Clone)]
pub struct TrustAnchorStore {
    roots: Vec<ParsedCertificate>,
    intermediates: Vec<ParsedCertificate>,
}

impl Default for TrustAnchorStore {
    fn default() -> Self {
        Self::icp_brasil_default().expect("bundled official ITI ICP-Brasil AC-Raiz roots are valid")
    }
}
impl TrustAnchorStore {
    /// Creates an empty trust anchor store (intended for explicit programmatic pinning
    /// and deterministic tests). For production ICP-Brasil validation, prefer
    /// [`TrustAnchorStore::bundled_icp_brasil`] or
    /// [`TrustAnchorStore::with_override_or_default`].
    pub fn new() -> Self {
        Self::empty()
    }

    /// Creates an empty trust anchor store.
    pub fn empty() -> Self {
        Self {
            roots: Vec::new(),
            intermediates: Vec::new(),
        }
    }

    /// Loads one or more self-signed root CA certificates from a PEM bundle.
    /// Fails closed if the bundle contains zero valid root certificates.
    pub fn from_pem_bundle(pem_bytes: &[u8]) -> Result<Self, CertificateError> {
        let parsed = parse_pem_certificates(pem_bytes)?;
        if parsed.is_empty() {
            return Err(CertificateError::UntrustedChain(
                "root CA PEM bundle contains no certificates".into(),
            ));
        }
        let mut store = Self::empty();
        for cert in parsed {
            store.add_root_ca(&cert.der)?;
        }
        Ok(store)
    }

    /// Loads one or more self-signed root CA certificates from a PEM file on disk.
    pub fn from_pem_file(path: &Path) -> Result<Self, CertificateError> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|err| {
                CertificateError::UntrustedChain(format!(
                    "failed to open root CA bundle {}: {err}",
                    path.display()
                ))
            })?
            .take((MAX_PEM_BUNDLE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|err| {
                CertificateError::UntrustedChain(format!(
                    "failed to read root CA bundle {}: {err}",
                    path.display()
                ))
            })?;
        if bytes.len() > MAX_PEM_BUNDLE_BYTES {
            return Err(CertificateError::UntrustedChain(format!(
                "root CA bundle {} exceeds {} byte limit",
                path.display(),
                MAX_PEM_BUNDLE_BYTES
            )));
        }
        Self::from_pem_bundle(&bytes)
    }

    /// Loads root CA trust anchors from an operator-supplied override file or directory.
    /// When `path` is a directory, loads all `.pem`, `.crt`, and `.cer` files in sorted order.
    pub fn from_override_path(path: &Path) -> Result<Self, CertificateError> {
        if path.is_dir() {
            let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(path)
                .map_err(|err| {
                    CertificateError::UntrustedChain(format!(
                        "failed to read root CA directory {}: {err}",
                        path.display()
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| {
                    CertificateError::UntrustedChain(format!(
                        "failed to list root CA directory {}: {err}",
                        path.display()
                    ))
                })?
                .into_iter()
                .map(|entry| entry.path())
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| {
                                ext.eq_ignore_ascii_case("pem")
                                    || ext.eq_ignore_ascii_case("crt")
                                    || ext.eq_ignore_ascii_case("cer")
                            })
                })
                .collect();
            entries.sort();

            let mut store = Self::empty();
            for file in entries {
                let loaded = Self::from_pem_file(&file)?;
                for root in loaded.roots {
                    store.roots.push(root);
                }
            }
            if store.is_empty() {
                return Err(CertificateError::UntrustedChain(format!(
                    "root CA directory {} contains no valid certificates",
                    path.display()
                )));
            }
            return Ok(store);
        }
        Self::from_pem_file(path)
    }

    /// Loads the bundled official ITI ICP-Brasil AC-Raiz root CA certificates
    /// (v5, v10, v11, and v12).
    pub fn bundled_icp_brasil() -> Result<Self, CertificateError> {
        let mut store = Self::empty();
        for pem in BUNDLED_ICP_BRASIL_ROOT_PEMS {
            let parsed = parse_pem_certificates(pem.as_bytes())?;
            for cert in parsed {
                store.add_root_ca(&cert.der)?;
            }
        }
        if store.is_empty() {
            return Err(CertificateError::UntrustedChain(
                "bundled ICP-Brasil root CA list contains no certificates".into(),
            ));
        }
        Ok(store)
    }

    /// Loads the bundled ITI ICP-Brasil AC-Raiz root CA certificates.
    pub fn icp_brasil_default() -> Result<Self, CertificateError> {
        Self::bundled_icp_brasil()
    }

    /// Loads root CA trust anchors from an operator-supplied override path (file or directory)
    /// if provided, otherwise loads the bundled ITI ICP-Brasil AC-Raiz root CA certificates.
    pub fn with_override_or_default(
        override_path: Option<&Path>,
    ) -> Result<Self, CertificateError> {
        match override_path {
            Some(path) => Self::from_override_path(path),
            None => Self::bundled_icp_brasil(),
        }
    }

    /// Alias for [`TrustAnchorStore::with_override_or_default`].
    pub fn load_icp_brasil_or_override(
        override_path: Option<&Path>,
    ) -> Result<Self, CertificateError> {
        Self::with_override_or_default(override_path)
    }

    pub fn add_root_ca(&mut self, bytes: &[u8]) -> Result<&mut Self, CertificateError> {
        let parsed = parse_certificate(bytes)?;
        ensure_ca_extensions(&parsed.cert, true)?;
        if parsed.cert.tbs_certificate.subject != parsed.cert.tbs_certificate.issuer {
            return Err(CertificateError::UntrustedChain(
                "root CA must be self-issued".into(),
            ));
        }
        verify_cert_signature(&parsed.cert, &parsed.cert)?;
        self.roots.push(parsed);
        Ok(self)
    }

    pub fn add_intermediate_ca(&mut self, bytes: &[u8]) -> Result<&mut Self, CertificateError> {
        let parsed = parse_certificate(bytes)?;
        ensure_ca_extensions(&parsed.cert, false)?;
        self.intermediates.push(parsed);
        Ok(self)
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn root_count(&self) -> usize {
        self.roots.len()
    }

    pub fn root_fingerprints(&self) -> Vec<[u8; 32]> {
        self.roots
            .iter()
            .map(|root| certificate_sha256(&root.der))
            .collect()
    }

    pub fn intermediate_count(&self) -> usize {
        self.intermediates.len()
    }
}

/// Verifies that an ICP-Brasil e-CNPJ X.509 certificate is bound to `expected_cnpj`.
///
/// Extracts candidate CNPJs from:
/// 1. Subject Alternative Name `otherName` extension OID `2.16.76.1.3.3` (DOC-ICP-04);
/// 2. Subject `CN` attribute in the standard ICP-Brasil format `...:<CNPJ_14_CHARS>`.
///
/// Comparison is normalized (optional punctuation stripped, uppercase ASCII) so both numeric
/// and alphanumeric CNPJs are matched case-insensitively. Fails closed if no CNPJ is present
/// in the certificate, if OID `2.16.76.1.3.3` is malformed, or if any extracted CNPJ differs
/// from `expected_cnpj`.
pub fn verify_icp_brasil_cnpj_binding(
    certificate_bytes: &[u8],
    expected_cnpj: &str,
) -> Result<(), CertificateError> {
    let expected = normalize_cnpj(expected_cnpj).ok_or_else(|| {
        CertificateError::InvalidPolicy(
            "expected CNPJ must be 14 ASCII alphanumeric characters".into(),
        )
    })?;
    let leaf = parse_certificate(certificate_bytes)?;
    let extracted = extract_icp_brasil_cnpjs(&leaf.cert)?;
    if extracted.is_empty() {
        return Err(CertificateError::InvalidPolicy(
            "e-CNPJ certificate does not contain an ICP-Brasil CNPJ (SAN otherName 2.16.76.1.3.3 or CN '...:<CNPJ>')"
                .into(),
        ));
    }
    if extracted.iter().any(|found| found != &expected) {
        return Err(CertificateError::InvalidPolicy(
            "e-CNPJ certificate CNPJ does not match requested cnpj".into(),
        ));
    }
    Ok(())
}

fn extract_icp_brasil_cnpjs(cert: &Certificate) -> Result<Vec<String>, CertificateError> {
    let mut cnpjs = Vec::new();

    if let Some(ext) = find_extension(cert, ID_CE_SUBJECT_ALT_NAME) {
        let san = SubjectAltName::from_der(ext.extn_value.as_bytes()).map_err(|err| {
            CertificateError::ParseError(format!("invalid SubjectAltName extension: {err}"))
        })?;
        for name in san.0 {
            if let GeneralName::OtherName(other) = name {
                if other.type_id == ICP_BRASIL_CNPJ_OTHER_NAME_OID {
                    let raw = decode_asn1_text(&other.value).ok_or_else(|| {
                        CertificateError::InvalidPolicy(
                            "malformed ICP-Brasil CNPJ SAN otherName (2.16.76.1.3.3)".into(),
                        )
                    })?;
                    let normalized = normalize_cnpj(&raw).ok_or_else(|| {
                        CertificateError::InvalidPolicy(
                            "invalid ICP-Brasil CNPJ value in SAN otherName (2.16.76.1.3.3)".into(),
                        )
                    })?;
                    cnpjs.push(normalized);
                }
            }
        }
    }

    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid == ID_AT_COMMON_NAME {
                if let Some(cn) = decode_asn1_text(&atv.value) {
                    if let Some((_, suffix)) = cn.rsplit_once(':') {
                        if let Some(normalized) = normalize_cnpj(suffix) {
                            cnpjs.push(normalized);
                        }
                    }
                }
            }
        }
    }

    Ok(cnpjs)
}

fn decode_asn1_text(any: &der::Any) -> Option<String> {
    match any.tag() {
        Tag::PrintableString
        | Tag::Utf8String
        | Tag::Ia5String
        | Tag::OctetString
        | Tag::TeletexString => std::str::from_utf8(any.value()).ok().map(str::to_owned),
        Tag::BmpString => {
            let (chunks, rem) = any.value().as_chunks::<2>();
            if !rem.is_empty() {
                return None;
            }
            let units: Vec<u16> = chunks
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

fn normalize_cnpj(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !matches!(c, '.' | '/' | '-'))
        .collect();
    if cleaned.len() != 14 || !cleaned.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(cleaned.to_ascii_uppercase())
}

/// Parses, cryptographically verifies, and checks revocation for an X.509 certificate,
/// producing a verified [`Registration`] strictly from authenticated certificate fields.
#[allow(clippy::too_many_arguments)]
pub fn verify_certificate_for_registration(
    certificate_bytes: &[u8],
    intermediate_chain: &[&[u8]],
    purpose: Purpose,
    environment: Environment,
    anchors: &TrustAnchorStore,
    policy: &IcpBrasilPolicy,
    revocation: &dyn RevocationChecker,
    now: u64,
) -> Result<Registration, CertificateError> {
    if environment != Environment::Pix {
        return Err(CertificateError::WrongEnvironment);
    }
    if anchors.is_empty() {
        return Err(CertificateError::UntrustedChain(
            "no pinned ICP-Brasil root trust anchors configured".into(),
        ));
    }

    let leaf = parse_certificate(certificate_bytes)?;
    let cert_fp = certificate_sha256(&leaf.der);
    let pubkey_fp = public_key_sha256(&leaf.cert)?;
    let (valid_from, valid_until) = extract_validity_timestamps(&leaf.cert)?;

    if now < valid_from || now >= valid_until {
        return Err(CertificateError::InactiveCertificate);
    }

    // Leaf must not be a CA or self-signed.
    if is_ca_certificate(&leaf.cert)? {
        return Err(CertificateError::UntrustedChain(
            "end-entity certificate must not have BasicConstraints CA=true".into(),
        ));
    }
    if leaf.cert.tbs_certificate.subject == leaf.cert.tbs_certificate.issuer {
        return Err(CertificateError::UntrustedChain(
            "self-signed leaf certificates are rejected".into(),
        ));
    }

    // Enforce ICP-Brasil policy OID and CERTPIC/CERTPIA key-usage segregation.
    validate_icp_brasil_policy(&leaf.cert, policy)?;
    validate_purpose_key_usage(&leaf.cert, purpose, policy.strict_purpose_segregation)?;

    // Parse caller-supplied intermediates and combine with pinned intermediates.
    let mut candidate_intermediates = anchors.intermediates.clone();
    for raw in intermediate_chain {
        let parsed = parse_certificate(raw)?;
        ensure_ca_extensions(&parsed.cert, false)?;
        candidate_intermediates.push(parsed);
    }

    // Verify full chain up to a pinned root CA and capture every (subject, issuer) link
    // so revocation is checked for the leaf and every intermediate CA in the chain.
    let chain_links = verify_chain_to_root(
        &leaf,
        &candidate_intermediates,
        &anchors.roots,
        now,
        policy.max_chain_depth,
    )?;

    // Verify revocation status for leaf and every intermediate CA (fails closed)
    // and compute the minimum `good_until` across the entire chain.
    let mut earliest_good_until: Option<u64> = None;
    for (subject, issuer) in chain_links {
        let subject_fp = certificate_sha256(&subject.der);
        let revocation_input = RevocationCheckInput {
            certificate_sha256: subject_fp,
            certificate_der: &subject.der,
            issuer_der: &issuer.der,
            now,
        };
        let decision = revocation.check_revocation(&revocation_input)?;
        if decision.revoked {
            return Err(CertificateError::InactiveCertificate);
        }
        if decision.good_until <= now {
            return Err(CertificateError::TrustNotChecked);
        }
        earliest_good_until = Some(
            earliest_good_until.map_or(decision.good_until, |cur| cur.min(decision.good_until)),
        );
    }

    let revocation_good_until = earliest_good_until.ok_or(CertificateError::TrustNotChecked)?;

    Ok(Registration {
        certificate_sha256: cert_fp,
        public_key_sha256: pubkey_fp,
        purpose,
        environment: Environment::Pix,
        valid_from,
        valid_until,
        chain_checked: true,
        revocation_good_until: Some(revocation_good_until),
        revoked: false,
    })
}

fn verify_chain_to_root<'a>(
    leaf: &'a ParsedCertificate,
    intermediates: &'a [ParsedCertificate],
    roots: &'a [ParsedCertificate],
    now: u64,
    max_depth: usize,
) -> Result<Vec<(&'a ParsedCertificate, &'a ParsedCertificate)>, CertificateError> {
    let mut current: &'a ParsedCertificate = leaf;
    let mut links: Vec<(&'a ParsedCertificate, &'a ParsedCertificate)> = Vec::new();
    let mut visited_ders: Vec<&'a [u8]> = vec![leaf.der.as_slice()];
    let mut intermediates_traversed: usize = 0;

    for depth in 0..=max_depth {
        // First check if `current` is directly issued by a pinned root CA.
        for root in roots {
            if current.cert.tbs_certificate.issuer == root.cert.tbs_certificate.subject
                && verify_cert_signature(&current.cert, &root.cert).is_ok()
            {
                check_validity_at(&root.cert, now)?;
                check_path_len(&root.cert, intermediates_traversed)?;
                links.push((current, root));
                return Ok(links);
            }
        }

        if depth == max_depth {
            break;
        }

        // Otherwise search intermediates for a valid issuer.
        let mut next_issuer: Option<&'a ParsedCertificate> = None;
        for inter in intermediates {
            if visited_ders.contains(&inter.der.as_slice()) {
                continue;
            }
            if links.iter().any(|(seen, _)| seen.der == inter.der) {
                continue;
            }
            if current.cert.tbs_certificate.issuer == inter.cert.tbs_certificate.subject
                && verify_cert_signature(&current.cert, &inter.cert).is_ok()
            {
                check_validity_at(&inter.cert, now)?;
                check_path_len(&inter.cert, intermediates_traversed)?;
                next_issuer = Some(inter);
                break;
            }
        }

        let Some(issuer) = next_issuer else {
            return Err(CertificateError::UntrustedChain(
                "certificate does not chain to any pinned ICP-Brasil trust anchor".into(),
            ));
        };
        links.push((current, issuer));
        visited_ders.push(issuer.der.as_slice());
        intermediates_traversed += 1;
        current = issuer;
    }

    Err(CertificateError::UntrustedChain(
        "certificate chain exceeds maximum depth without reaching a pinned root".into(),
    ))
}

fn check_validity_at(cert: &Certificate, now: u64) -> Result<(), CertificateError> {
    let (from, until) = extract_validity_timestamps(cert)?;
    if now < from || now >= until {
        return Err(CertificateError::InactiveCertificate);
    }
    Ok(())
}

fn is_ca_certificate(cert: &Certificate) -> Result<bool, CertificateError> {
    let Some(ext) = find_extension(cert, ID_CE_BASIC_CONSTRAINTS) else {
        return Ok(false);
    };
    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(|err| {
        CertificateError::ParseError(format!("invalid BasicConstraints extension: {err}"))
    })?;
    Ok(bc.ca)
}

fn ensure_ca_extensions(cert: &Certificate, is_root: bool) -> Result<(), CertificateError> {
    let ext = find_extension(cert, ID_CE_BASIC_CONSTRAINTS).ok_or_else(|| {
        CertificateError::UntrustedChain("CA certificate missing BasicConstraints".into())
    })?;
    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes()).map_err(|err| {
        CertificateError::ParseError(format!("invalid CA BasicConstraints: {err}"))
    })?;
    if !bc.ca {
        return Err(CertificateError::UntrustedChain(
            "CA certificate has BasicConstraints CA=false".into(),
        ));
    }

    let ku_ext = find_extension(cert, ID_CE_KEY_USAGE).ok_or_else(|| {
        CertificateError::UntrustedChain(format!(
            "{} CA certificate missing KeyUsage extension",
            if is_root { "root" } else { "intermediate" }
        ))
    })?;
    let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
        .map_err(|err| CertificateError::ParseError(format!("invalid CA KeyUsage: {err}")))?;
    if !ku.0.contains(KeyUsages::KeyCertSign) {
        return Err(CertificateError::UntrustedChain(
            "CA certificate missing keyCertSign KeyUsage".into(),
        ));
    }
    Ok(())
}

fn check_path_len(
    ca_cert: &Certificate,
    intermediates_below: usize,
) -> Result<(), CertificateError> {
    let Some(ext) = find_extension(ca_cert, ID_CE_BASIC_CONSTRAINTS) else {
        return Ok(());
    };
    let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
        .map_err(|err| CertificateError::ParseError(format!("invalid BasicConstraints: {err}")))?;
    if let Some(limit) = bc.path_len_constraint {
        if intermediates_below > usize::from(limit) {
            return Err(CertificateError::UntrustedChain(
                "CA pathLenConstraint exceeded".into(),
            ));
        }
    }
    Ok(())
}

fn validate_icp_brasil_policy(
    cert: &Certificate,
    policy: &IcpBrasilPolicy,
) -> Result<(), CertificateError> {
    let Some(prefix) = &policy.required_policy_oid_prefix else {
        return Ok(());
    };
    let ext = find_extension(cert, ID_CE_CERTIFICATE_POLICIES).ok_or_else(|| {
        CertificateError::InvalidPolicy("missing CertificatePolicies extension".into())
    })?;
    let policies = CertificatePolicies::from_der(ext.extn_value.as_bytes()).map_err(|err| {
        CertificateError::ParseError(format!("invalid CertificatePolicies extension: {err}"))
    })?;
    let has_icp_brasil = policies
        .0
        .iter()
        .any(|info| info.policy_identifier.to_string().starts_with(prefix));
    if !has_icp_brasil {
        return Err(CertificateError::InvalidPolicy(format!(
            "certificate does not contain required ICP-Brasil policy OID prefix {prefix}"
        )));
    }
    Ok(())
}

fn validate_purpose_key_usage(
    cert: &Certificate,
    purpose: Purpose,
    strict: bool,
) -> Result<(), CertificateError> {
    let ku_ext = find_extension(cert, ID_CE_KEY_USAGE).ok_or_else(|| {
        CertificateError::InvalidKeyUsage("leaf certificate missing KeyUsage extension".into())
    })?;
    let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
        .map_err(|err| CertificateError::ParseError(format!("invalid KeyUsage: {err}")))?;

    let eku: Option<ExtendedKeyUsage> = match find_extension(cert, ID_CE_EXT_KEY_USAGE) {
        Some(ext) => Some(
            ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).map_err(|err| {
                CertificateError::ParseError(format!("invalid ExtendedKeyUsage: {err}"))
            })?,
        ),
        None => None,
    };

    let has_client_auth = eku
        .as_ref()
        .is_some_and(|list| list.0.contains(&ID_KP_CLIENT_AUTH));

    match purpose {
        Purpose::CertpicChannel => {
            if !ku.0.contains(KeyUsages::DigitalSignature) {
                return Err(CertificateError::InvalidKeyUsage(
                    "CERTPIC requires digitalSignature KeyUsage".into(),
                ));
            }
            if !has_client_auth {
                return Err(CertificateError::InvalidKeyUsage(
                    "CERTPIC requires id-kp-clientAuth ExtendedKeyUsage".into(),
                ));
            }
            if strict && ku.0.contains(KeyUsages::NonRepudiation) {
                return Err(CertificateError::InvalidKeyUsage(
                    "CERTPIC must not carry nonRepudiation/contentCommitment KeyUsage".into(),
                ));
            }
        }
        Purpose::CertpiaMessage => {
            if !ku.0.contains(KeyUsages::DigitalSignature)
                || !ku.0.contains(KeyUsages::NonRepudiation)
            {
                return Err(CertificateError::InvalidKeyUsage(
                    "CERTPIA requires digitalSignature and nonRepudiation KeyUsage".into(),
                ));
            }
            if strict && has_client_auth {
                return Err(CertificateError::InvalidKeyUsage(
                    "CERTPIA must not carry id-kp-clientAuth ExtendedKeyUsage".into(),
                ));
            }
        }
    }

    Ok(())
}

fn find_extension(cert: &Certificate, oid: ObjectIdentifier) -> Option<&x509_cert::ext::Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|ext| ext.extn_id == oid)
}

fn verify_cert_signature(cert: &Certificate, issuer: &Certificate) -> Result<(), CertificateError> {
    let tbs_der = cert
        .tbs_certificate
        .to_der()
        .map_err(|err| CertificateError::ParseError(format!("encode TBS DER: {err}")))?;
    let sig_bytes = cert.signature.as_bytes().ok_or_else(|| {
        CertificateError::ParseError("certificate signature bitstring is not byte-aligned".into())
    })?;
    verify_signature_with_spki(
        &tbs_der,
        &cert.signature_algorithm.oid,
        sig_bytes,
        &issuer.tbs_certificate.subject_public_key_info,
    )
}

fn verify_signature_with_spki(
    message: &[u8],
    alg_oid: &ObjectIdentifier,
    signature_bytes: &[u8],
    spki: &x509_cert::spki::SubjectPublicKeyInfoOwned,
) -> Result<(), CertificateError> {
    let spki_der = spki
        .to_der()
        .map_err(|err| CertificateError::ParseError(format!("encode issuer SPKI: {err}")))?;

    if *alg_oid == ECDSA_WITH_SHA_256 {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{DerSignature, VerifyingKey};

        let key_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
            CertificateError::UntrustedChain("malformed P-256 issuer public key bitstring".into())
        })?;
        let verifying_key = VerifyingKey::from_sec1_bytes(key_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid P-256 issuer key: {err}"))
        })?;
        let sig = DerSignature::from_bytes(signature_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid ECDSA P-256 signature: {err}"))
        })?;
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CertificateError::UntrustedChain("ECDSA P-256 signature mismatch".into()))
    } else if *alg_oid == ECDSA_WITH_SHA_384 {
        use p384::ecdsa::signature::Verifier as _;
        use p384::ecdsa::{DerSignature, VerifyingKey};

        let key_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
            CertificateError::UntrustedChain("malformed P-384 issuer public key bitstring".into())
        })?;
        let verifying_key = VerifyingKey::from_sec1_bytes(key_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid P-384 issuer key: {err}"))
        })?;
        let sig = DerSignature::from_bytes(signature_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid ECDSA P-384 signature: {err}"))
        })?;
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CertificateError::UntrustedChain("ECDSA P-384 signature mismatch".into()))
    } else if *alg_oid == SHA_256_WITH_RSA_ENCRYPTION {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::pkcs8::DecodePublicKey;
        use rsa::RsaPublicKey;

        let public_key = RsaPublicKey::from_public_key_der(&spki_der).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA issuer key: {err}"))
        })?;
        let verifying_key = VerifyingKey::<Sha256>::new(public_key);
        let sig = Signature::try_from(signature_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA signature: {err}"))
        })?;
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CertificateError::UntrustedChain("RSA-SHA256 signature mismatch".into()))
    } else if *alg_oid == SHA_384_WITH_RSA_ENCRYPTION {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::pkcs8::DecodePublicKey;
        use rsa::RsaPublicKey;

        let public_key = RsaPublicKey::from_public_key_der(&spki_der).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA issuer key: {err}"))
        })?;
        let verifying_key = VerifyingKey::<Sha384>::new(public_key);
        let sig = Signature::try_from(signature_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA signature: {err}"))
        })?;
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CertificateError::UntrustedChain("RSA-SHA384 signature mismatch".into()))
    } else if *alg_oid == SHA_512_WITH_RSA_ENCRYPTION {
        use rsa::pkcs1v15::{Signature, VerifyingKey};
        use rsa::pkcs8::DecodePublicKey;
        use rsa::RsaPublicKey;

        let public_key = RsaPublicKey::from_public_key_der(&spki_der).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA issuer key: {err}"))
        })?;
        let verifying_key = VerifyingKey::<Sha512>::new(public_key);
        let sig = Signature::try_from(signature_bytes).map_err(|err| {
            CertificateError::UntrustedChain(format!("invalid RSA signature: {err}"))
        })?;
        verifying_key
            .verify(message, &sig)
            .map_err(|_| CertificateError::UntrustedChain("RSA-SHA512 signature mismatch".into()))
    } else {
        Err(CertificateError::UntrustedChain(format!(
            "unsupported signature algorithm OID: {alg_oid}"
        )))
    }
}

fn time_to_unix(time: &Time) -> Result<u64, CertificateError> {
    let dt = match time {
        Time::UtcTime(utc) => utc.to_date_time(),
        Time::GeneralTime(gt) => gt.to_date_time(),
    };
    Ok(dt.unix_duration().as_secs())
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Raw CRL or OCSP proof supplied to [`CrlOcspRevocationChecker`].
#[derive(Debug, Clone)]
pub enum RevocationEvidence {
    CrlDer(Vec<u8>),
    OcspDer(Vec<u8>),
}

/// Source that retrieves raw CRL or OCSP responses for a certificate.
pub trait RevocationSource: Send + Sync {
    fn fetch_evidence(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationEvidence, CertificateError>;
}

/// Deterministic in-memory revocation source for offline tests and pre-fetched bundles.
#[derive(Debug, Default)]
pub struct InMemoryRevocationSource {
    by_cert_fingerprint: HashMap<[u8; 32], RevocationEvidence>,
    default_evidence: Option<RevocationEvidence>,
}

impl InMemoryRevocationSource {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_crl(mut self, crl_der: Vec<u8>) -> Self {
        self.default_evidence = Some(RevocationEvidence::CrlDer(crl_der));
        self
    }

    pub fn with_cert_evidence(
        mut self,
        certificate_sha256: [u8; 32],
        evidence: RevocationEvidence,
    ) -> Self {
        self.by_cert_fingerprint
            .insert(certificate_sha256, evidence);
        self
    }
}

impl RevocationSource for InMemoryRevocationSource {
    fn fetch_evidence(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationEvidence, CertificateError> {
        if let Some(evidence) = self.by_cert_fingerprint.get(&input.certificate_sha256) {
            return Ok(evidence.clone());
        }
        self.default_evidence.clone().ok_or_else(|| {
            CertificateError::RevocationCheckFailed("no CRL or OCSP evidence available".into())
        })
    }
}

/// Default fail-closed CRL and OCSP [`RevocationChecker`] implementation.
pub struct CrlOcspRevocationChecker {
    source: Arc<dyn RevocationSource>,
}

impl CrlOcspRevocationChecker {
    pub fn new(source: Arc<dyn RevocationSource>) -> Self {
        Self { source }
    }
}

impl RevocationChecker for CrlOcspRevocationChecker {
    fn check_revocation(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, CertificateError> {
        let leaf = Certificate::from_der(input.certificate_der)
            .map_err(|err| CertificateError::ParseError(format!("leaf DER: {err}")))?;
        let issuer = Certificate::from_der(input.issuer_der)
            .map_err(|err| CertificateError::ParseError(format!("issuer DER: {err}")))?;

        match self.source.fetch_evidence(input)? {
            RevocationEvidence::CrlDer(crl_der) => verify_crl(&crl_der, &leaf, &issuer, input.now),
            RevocationEvidence::OcspDer(ocsp_der) => {
                verify_ocsp(&ocsp_der, &leaf, &issuer, input.now)
            }
        }
    }
}

/// Cryptographically verifies a DER-encoded X.509 CRL against the issuer certificate.
pub fn verify_crl(
    crl_der: &[u8],
    leaf: &Certificate,
    issuer: &Certificate,
    now: u64,
) -> Result<RevocationDecision, CertificateError> {
    let crl = CertificateList::from_der(crl_der).map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("invalid CRL DER: {err}"))
    })?;

    if crl.tbs_cert_list.issuer != issuer.tbs_certificate.subject {
        return Err(CertificateError::RevocationCheckFailed(
            "CRL issuer does not match certificate issuer".into(),
        ));
    }

    let tbs_der = crl.tbs_cert_list.to_der().map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("encode CRL TBS DER: {err}"))
    })?;
    let sig_bytes = crl.signature.as_bytes().ok_or_else(|| {
        CertificateError::RevocationCheckFailed("CRL signature bitstring not byte-aligned".into())
    })?;
    verify_signature_with_spki(
        &tbs_der,
        &crl.signature_algorithm.oid,
        sig_bytes,
        &issuer.tbs_certificate.subject_public_key_info,
    )
    .map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("CRL signature invalid: {err}"))
    })?;

    let this_update = time_to_unix(&crl.tbs_cert_list.this_update)?;
    if now < this_update {
        return Err(CertificateError::TrustNotChecked);
    }
    let next_update_time = crl
        .tbs_cert_list
        .next_update
        .as_ref()
        .ok_or(CertificateError::TrustNotChecked)?;
    let next_update = time_to_unix(next_update_time)?;
    if now >= next_update {
        return Err(CertificateError::TrustNotChecked);
    }

    let target_serial = &leaf.tbs_certificate.serial_number;
    let revoked = crl
        .tbs_cert_list
        .revoked_certificates
        .as_ref()
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| &entry.serial_number == target_serial)
        });

    Ok(RevocationDecision {
        revoked,
        good_until: next_update,
    })
}

/// Cryptographically verifies a DER-encoded OCSP response against the issuer certificate.
pub fn verify_ocsp(
    ocsp_der: &[u8],
    leaf: &Certificate,
    issuer: &Certificate,
    now: u64,
) -> Result<RevocationDecision, CertificateError> {
    let response = OcspResponse::from_der(ocsp_der).map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("invalid OCSP response DER: {err}"))
    })?;

    if response.response_status != OcspResponseStatus::Successful {
        return Err(CertificateError::RevocationCheckFailed(format!(
            "OCSP response status not successful: {:?}",
            response.response_status
        )));
    }

    let resp_bytes = response.response_bytes.ok_or_else(|| {
        CertificateError::RevocationCheckFailed("OCSP response missing responseBytes".into())
    })?;
    if resp_bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err(CertificateError::RevocationCheckFailed(
            "unsupported OCSP response type (expected id-pkix-ocsp-basic)".into(),
        ));
    }

    let basic = BasicOcspResponse::from_der(resp_bytes.response.as_bytes()).map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("invalid BasicOcspResponse DER: {err}"))
    })?;

    // Resolve signing key: either issuer directly or a delegated responder cert signed by issuer.
    let signer_cert = select_ocsp_signer(&basic, issuer, now)?;

    let tbs_der = basic.tbs_response_data.to_der().map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("encode OCSP TBS DER: {err}"))
    })?;
    let sig_bytes = basic.signature.as_bytes().ok_or_else(|| {
        CertificateError::RevocationCheckFailed("OCSP signature bitstring not byte-aligned".into())
    })?;
    verify_signature_with_spki(
        &tbs_der,
        &basic.signature_algorithm.oid,
        sig_bytes,
        &signer_cert.tbs_certificate.subject_public_key_info,
    )
    .map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("OCSP signature invalid: {err}"))
    })?;

    let issuer_name_der =
        issuer.tbs_certificate.subject.to_der().map_err(|err| {
            CertificateError::ParseError(format!("encode issuer subject DER: {err}"))
        })?;
    let issuer_key_bytes = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();

    let single = basic
        .tbs_response_data
        .responses
        .iter()
        .find(|sr| {
            sr.cert_id.serial_number == leaf.tbs_certificate.serial_number
                && cert_id_hashes_match(&sr.cert_id, &issuer_name_der, issuer_key_bytes)
        })
        .ok_or_else(|| {
            CertificateError::RevocationCheckFailed(
                "OCSP response contains no matching CertID for certificate".into(),
            )
        })?;

    let this_update = single
        .this_update
        .0
        .to_date_time()
        .unix_duration()
        .as_secs();
    if now < this_update {
        return Err(CertificateError::TrustNotChecked);
    }
    let next_update = single
        .next_update
        .as_ref()
        .ok_or(CertificateError::TrustNotChecked)?
        .0
        .to_date_time()
        .unix_duration()
        .as_secs();
    if now >= next_update {
        return Err(CertificateError::TrustNotChecked);
    }

    match single.cert_status {
        CertStatus::Good(_) => Ok(RevocationDecision {
            revoked: false,
            good_until: next_update,
        }),
        CertStatus::Revoked(_) => Ok(RevocationDecision {
            revoked: true,
            good_until: next_update,
        }),
        CertStatus::Unknown(_) => Err(CertificateError::TrustNotChecked),
    }
}

fn select_ocsp_signer<'a>(
    basic: &'a BasicOcspResponse,
    issuer: &'a Certificate,
    now: u64,
) -> Result<&'a Certificate, CertificateError> {
    if let Some(certs) = &basic.certs {
        for candidate in certs {
            if candidate.tbs_certificate.subject == issuer.tbs_certificate.subject {
                return Ok(issuer);
            }
            if candidate.tbs_certificate.issuer == issuer.tbs_certificate.subject
                && verify_cert_signature(candidate, issuer).is_ok()
                && check_validity_at(candidate, now).is_ok()
            {
                let has_ocsp_signing = find_extension(candidate, ID_CE_EXT_KEY_USAGE)
                    .and_then(|ext| ExtendedKeyUsage::from_der(ext.extn_value.as_bytes()).ok())
                    .is_some_and(|eku| eku.0.contains(&ID_KP_OCSP_SIGNING));
                if has_ocsp_signing {
                    return Ok(candidate);
                }
            }
        }
    }
    Ok(issuer)
}

fn cert_id_hashes_match(
    cert_id: &x509_ocsp::CertId,
    issuer_name_der: &[u8],
    issuer_key_bytes: &[u8],
) -> bool {
    let alg = &cert_id.hash_algorithm.oid;
    if *alg == ID_SHA256 {
        let name_hash: [u8; 32] = Sha256::digest(issuer_name_der).into();
        let key_hash: [u8; 32] = Sha256::digest(issuer_key_bytes).into();
        cert_id.issuer_name_hash.as_bytes() == name_hash
            && cert_id.issuer_key_hash.as_bytes() == key_hash
    } else if *alg == ID_SHA1 {
        let name_hash: [u8; 20] = Sha1::digest(issuer_name_der).into();
        let key_hash: [u8; 20] = Sha1::digest(issuer_key_bytes).into();
        cert_id.issuer_name_hash.as_bytes() == name_hash
            && cert_id.issuer_key_hash.as_bytes() == key_hash
    } else {
        false
    }
}

/// Extracts HTTP(S) CRL Distribution Point URLs from a certificate's
/// `CRLDistributionPoints` (`2.5.29.31`) extension.
pub fn extract_crl_distribution_points(
    cert: &Certificate,
) -> Result<Vec<String>, CertificateError> {
    let Some(ext) = find_extension(cert, ID_CE_CRL_DISTRIBUTION_POINTS) else {
        return Ok(Vec::new());
    };
    let cdp = CrlDistributionPoints::from_der(ext.extn_value.as_bytes()).map_err(|err| {
        CertificateError::ParseError(format!("invalid CRLDistributionPoints extension: {err}"))
    })?;
    let mut urls = Vec::new();
    for dp in &cdp.0 {
        if let Some(DistributionPointName::FullName(names)) = &dp.distribution_point {
            for name in names {
                if let GeneralName::UniformResourceIdentifier(uri) = name {
                    let s = uri.as_str().trim();
                    if s.starts_with("http://") || s.starts_with("https://") {
                        urls.push(s.to_string());
                    }
                }
            }
        }
    }
    Ok(urls)
}

/// Extracts HTTP(S) OCSP responder URLs from a certificate's
/// `AuthorityInfoAccess` (`1.3.6.1.5.5.7.1.1`) extension (`id-ad-ocsp`).
pub fn extract_ocsp_urls(cert: &Certificate) -> Result<Vec<String>, CertificateError> {
    let Some(ext) = find_extension(cert, ID_PE_AUTHORITY_INFO_ACCESS) else {
        return Ok(Vec::new());
    };
    let aia = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes()).map_err(|err| {
        CertificateError::ParseError(format!("invalid AuthorityInfoAccess extension: {err}"))
    })?;
    let mut urls = Vec::new();
    for desc in &aia.0 {
        if desc.access_method == ID_AD_OCSP {
            if let GeneralName::UniformResourceIdentifier(uri) = &desc.access_location {
                let s = uri.as_str().trim();
                if s.starts_with("http://") || s.starts_with("https://") {
                    urls.push(s.to_string());
                }
            }
        }
    }
    Ok(urls)
}

/// Alias for [`extract_ocsp_urls`] kept for backward compatibility with callers and tests.
pub fn extract_ocsp_responders(cert: &Certificate) -> Result<Vec<String>, CertificateError> {
    extract_ocsp_urls(cert)
}

/// Constructs a DER-encoded RFC 6960 `OCSPRequest` for `(leaf, issuer)` using SHA-256 `CertID`.
pub fn build_ocsp_request_der(
    leaf: &Certificate,
    issuer: &Certificate,
) -> Result<Vec<u8>, CertificateError> {
    let issuer_name_der =
        issuer.tbs_certificate.subject.to_der().map_err(|err| {
            CertificateError::ParseError(format!("encode issuer subject DER: {err}"))
        })?;
    let issuer_key_bytes = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let name_hash: [u8; 32] = Sha256::digest(&issuer_name_der).into();
    let key_hash: [u8; 32] = Sha256::digest(issuer_key_bytes).into();

    let cert_id = CertId {
        hash_algorithm: AlgorithmIdentifierOwned {
            oid: ID_SHA256,
            parameters: None,
        },
        issuer_name_hash: OctetString::new(name_hash).map_err(|err| {
            CertificateError::ParseError(format!("encode OCSP issuerNameHash: {err}"))
        })?,
        issuer_key_hash: OctetString::new(key_hash).map_err(|err| {
            CertificateError::ParseError(format!("encode OCSP issuerKeyHash: {err}"))
        })?,
        serial_number: leaf.tbs_certificate.serial_number.clone(),
    };

    let req = OcspRequest {
        tbs_request: OcspTbsRequest {
            version: OcspVersion::V1,
            requestor_name: None,
            request_list: vec![OcspSingleRequest {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    };

    req.to_der()
        .map_err(|err| CertificateError::ParseError(format!("encode OCSPRequest DER: {err}")))
}

#[cfg(feature = "psp-http")]
const MAX_CRL_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
#[cfg(feature = "psp-http")]
const MAX_OCSP_RESPONSE_BYTES: u64 = 1024 * 1024;
#[cfg(feature = "psp-http")]
const MAX_REVOCATION_URLS: usize = 8;

#[cfg(feature = "psp-http")]
fn validate_revocation_url(url: &str, allow_loopback: bool) -> Result<(), CertificateError> {
    match arkhe_core::egress::validate_ureq_endpoint(url, allow_loopback) {
        Ok(_) => Ok(()),
        // RFC 5280 (CDP) and RFC 6960 (OCSP) legitimately serve signed revocation artifacts
        // over public cleartext HTTP. `validate_ureq_endpoint` only returns
        // `CleartextNonLoopback` after verifying scheme, userinfo, metadata hostnames,
        // loopback policy, and outbound IP ranges (RFC1918, IMDS, CGNAT, ULA, link-local).
        Err(arkhe_core::egress::EgressError::CleartextNonLoopback(_)) => Ok(()),
        Err(err) => Err(CertificateError::RevocationCheckFailed(format!(
            "revocation URL blocked by anti-SSRF policy ({url}): {err}"
        ))),
    }
}

#[cfg(feature = "psp-http")]
fn build_revocation_http_agent(
    config: HttpRevocationConfig,
) -> Result<ureq::Agent, CertificateError> {
    if config.timeout.is_zero() {
        return Err(CertificateError::RevocationCheckFailed(
            "revocation HTTP timeout must be non-zero".into(),
        ));
    }
    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(config.timeout))
        .max_redirects(0)
        .max_redirects_will_error(true)
        .http_status_as_error(false)
        .proxy(None)
        .build();
    Ok(arkhe_core::egress::build_hardened_ureq_agent(
        agent_config,
        config.allow_loopback,
    ))
}

#[cfg(feature = "psp-http")]
fn fetch_crl_from_url(
    agent: &ureq::Agent,
    url: &str,
    allow_loopback: bool,
) -> Result<Vec<u8>, CertificateError> {
    validate_revocation_url(url, allow_loopback)?;
    let mut response = agent.get(url).call().map_err(|err| {
        CertificateError::RevocationCheckFailed(format!("CRL HTTP fetch from {url} failed: {err}"))
    })?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(CertificateError::RevocationCheckFailed(format!(
            "CRL HTTP endpoint {url} returned status {status}"
        )));
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_CRL_RESPONSE_BYTES)
        .read_to_vec()
        .map_err(|err| {
            CertificateError::RevocationCheckFailed(format!("CRL HTTP read failed: {err}"))
        })
}

#[cfg(feature = "psp-http")]
fn fetch_ocsp_from_url(
    agent: &ureq::Agent,
    url: &str,
    ocsp_req_der: &[u8],
    allow_loopback: bool,
) -> Result<Vec<u8>, CertificateError> {
    validate_revocation_url(url, allow_loopback)?;
    let mut response = agent
        .post(url)
        .header("Content-Type", "application/ocsp-request")
        .header("Accept", "application/ocsp-response")
        .send(ocsp_req_der)
        .map_err(|err| {
            CertificateError::RevocationCheckFailed(format!(
                "OCSP HTTP request to {url} failed: {err}"
            ))
        })?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(CertificateError::RevocationCheckFailed(format!(
            "OCSP HTTP endpoint {url} returned status {status}"
        )));
    }
    response
        .body_mut()
        .with_config()
        .limit(MAX_OCSP_RESPONSE_BYTES)
        .read_to_vec()
        .map_err(|err| {
            CertificateError::RevocationCheckFailed(format!("OCSP HTTP read failed: {err}"))
        })
}

/// Configuration for live HTTP CRL/OCSP revocation clients (`x509` + `psp-http` features).
///
/// Production deployments must keep `allow_loopback = false` (fail-closed default);
/// set `allow_loopback = true` only for local integration tests.
#[cfg(feature = "psp-http")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpRevocationConfig {
    pub timeout: std::time::Duration,
    pub allow_loopback: bool,
}

#[cfg(feature = "psp-http")]
impl HttpRevocationConfig {
    /// Creates a fail-closed production configuration (`allow_loopback = false`).
    pub const fn new(timeout: std::time::Duration) -> Self {
        Self {
            timeout,
            allow_loopback: false,
        }
    }

    /// Configures whether loopback hosts/IPs (`127.0.0.0/8`, `::1`, `localhost`) are allowed.
    pub const fn with_allow_loopback(mut self, allow_loopback: bool) -> Self {
        self.allow_loopback = allow_loopback;
        self
    }
}

/// Live HTTP CRL fetcher (`x509` + `psp-http` features) supporting either a pinned
/// CRL URL or dynamic extraction from the certificate's `CRLDistributionPoints` extension.
#[cfg(feature = "psp-http")]
pub struct HttpCrlRevocationSource {
    crl_url: Option<String>,
    agent: ureq::Agent,
    allow_loopback: bool,
}

#[cfg(feature = "psp-http")]
impl HttpCrlRevocationSource {
    pub fn new(
        crl_url: impl Into<String>,
        timeout: std::time::Duration,
    ) -> Result<Self, CertificateError> {
        Self::with_config(Some(crl_url.into()), HttpRevocationConfig::new(timeout))
    }

    /// Creates an HTTP CRL source that resolves URLs dynamically from each certificate's
    /// `CRLDistributionPoints` extension (fail-closed `allow_loopback = false`).
    pub fn from_certificate_cdp(timeout: std::time::Duration) -> Result<Self, CertificateError> {
        Self::with_config(None, HttpRevocationConfig::new(timeout))
    }

    /// Creates an HTTP CRL source with explicit [`HttpRevocationConfig`].
    pub fn with_config(
        crl_url: Option<String>,
        config: HttpRevocationConfig,
    ) -> Result<Self, CertificateError> {
        if let Some(ref url) = crl_url {
            validate_revocation_url(url, config.allow_loopback)?;
        }
        let agent = build_revocation_http_agent(config)?;
        Ok(Self {
            crl_url,
            agent,
            allow_loopback: config.allow_loopback,
        })
    }

    /// Returns whether loopback targets are permitted by this CRL source.
    pub const fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }
}

#[cfg(feature = "psp-http")]
impl RevocationSource for HttpCrlRevocationSource {
    fn fetch_evidence(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationEvidence, CertificateError> {
        if let Some(url) = &self.crl_url {
            let der = fetch_crl_from_url(&self.agent, url, self.allow_loopback)?;
            return Ok(RevocationEvidence::CrlDer(der));
        }

        let cert = Certificate::from_der(input.certificate_der)
            .map_err(|err| CertificateError::ParseError(format!("leaf DER: {err}")))?;
        let urls = extract_crl_distribution_points(&cert)?;
        if urls.is_empty() {
            return Err(CertificateError::RevocationCheckFailed(
                "certificate contains no HTTP(S) CRLDistributionPoints URLs".into(),
            ));
        }

        let mut last_err = None;
        for url in urls.iter().take(MAX_REVOCATION_URLS) {
            match fetch_crl_from_url(&self.agent, url, self.allow_loopback) {
                Ok(der) => return Ok(RevocationEvidence::CrlDer(der)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            CertificateError::RevocationCheckFailed("all CRL distribution points failed".into())
        }))
    }
}

/// Live HTTP OCSP client (`x509` + `psp-http` features) supporting either a pinned
/// OCSP responder URL or dynamic extraction from the certificate's `AuthorityInfoAccess` extension.
#[cfg(feature = "psp-http")]
pub struct HttpOcspRevocationSource {
    ocsp_url: Option<String>,
    agent: ureq::Agent,
    allow_loopback: bool,
}

#[cfg(feature = "psp-http")]
impl HttpOcspRevocationSource {
    pub fn new(
        ocsp_url: impl Into<String>,
        timeout: std::time::Duration,
    ) -> Result<Self, CertificateError> {
        Self::with_config(Some(ocsp_url.into()), HttpRevocationConfig::new(timeout))
    }

    /// Creates an HTTP OCSP client that resolves responder URLs dynamically from each
    /// certificate's `AuthorityInfoAccess` (`id-ad-ocsp`) extension (fail-closed `allow_loopback = false`).
    pub fn from_certificate_aia(timeout: std::time::Duration) -> Result<Self, CertificateError> {
        Self::with_config(None, HttpRevocationConfig::new(timeout))
    }

    /// Creates an HTTP OCSP client with explicit [`HttpRevocationConfig`].
    pub fn with_config(
        ocsp_url: Option<String>,
        config: HttpRevocationConfig,
    ) -> Result<Self, CertificateError> {
        if let Some(ref url) = ocsp_url {
            validate_revocation_url(url, config.allow_loopback)?;
        }
        let agent = build_revocation_http_agent(config)?;
        Ok(Self {
            ocsp_url,
            agent,
            allow_loopback: config.allow_loopback,
        })
    }

    /// Alias for [`HttpOcspRevocationSource::from_certificate_aia`].
    pub fn from_aia(timeout: std::time::Duration) -> Result<Self, CertificateError> {
        Self::from_certificate_aia(timeout)
    }

    /// Alias for [`HttpOcspRevocationSource::new`].
    pub fn with_url(
        ocsp_url: impl Into<String>,
        timeout: std::time::Duration,
    ) -> Result<Self, CertificateError> {
        Self::new(ocsp_url, timeout)
    }

    /// Returns whether loopback targets are permitted by this OCSP source.
    pub const fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }
}

#[cfg(feature = "psp-http")]
impl RevocationSource for HttpOcspRevocationSource {
    fn fetch_evidence(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationEvidence, CertificateError> {
        let cert = Certificate::from_der(input.certificate_der)
            .map_err(|err| CertificateError::ParseError(format!("leaf DER: {err}")))?;
        let issuer = Certificate::from_der(input.issuer_der)
            .map_err(|err| CertificateError::ParseError(format!("issuer DER: {err}")))?;
        let ocsp_req_der = build_ocsp_request_der(&cert, &issuer)?;

        if let Some(url) = &self.ocsp_url {
            let der = fetch_ocsp_from_url(&self.agent, url, &ocsp_req_der, self.allow_loopback)?;
            return Ok(RevocationEvidence::OcspDer(der));
        }

        let urls = extract_ocsp_urls(&cert)?;
        if urls.is_empty() {
            return Err(CertificateError::RevocationCheckFailed(
                "certificate contains no HTTP(S) AuthorityInfoAccess OCSP URLs".into(),
            ));
        }

        let mut last_err = None;
        for url in urls.iter().take(MAX_REVOCATION_URLS) {
            match fetch_ocsp_from_url(&self.agent, url, &ocsp_req_der, self.allow_loopback) {
                Ok(der) => return Ok(RevocationEvidence::OcspDer(der)),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            CertificateError::RevocationCheckFailed("all OCSP responder URLs failed".into())
        }))
    }
}

/// Fail-closed live [`RevocationChecker`] (`x509` + `psp-http` features) that extracts
/// AIA (`id-ad-ocsp`) and CDP (`cRLDistributionPoints`) URLs from each certificate in the
/// chain, queries OCSP first (verified with [`verify_ocsp`]), and falls back to CRL
/// (verified with [`verify_crl`]) only when OCSP endpoints are absent or unreachable.
///
/// Cryptographically verified OCSP `Revoked`, `Unknown`, or expired `nextUpdate`
/// responses fail closed immediately without falling back to a potentially stale CRL.
#[cfg(feature = "psp-http")]
pub struct HttpOcspCrlRevocationChecker {
    agent: ureq::Agent,
    allow_loopback: bool,
}

#[cfg(feature = "psp-http")]
impl HttpOcspCrlRevocationChecker {
    pub fn new(timeout: std::time::Duration) -> Result<Self, CertificateError> {
        Self::with_config(HttpRevocationConfig::new(timeout))
    }

    /// Creates an HTTP OCSP/CRL revocation checker with explicit [`HttpRevocationConfig`].
    pub fn with_config(config: HttpRevocationConfig) -> Result<Self, CertificateError> {
        let agent = build_revocation_http_agent(config)?;
        Ok(Self {
            agent,
            allow_loopback: config.allow_loopback,
        })
    }

    /// Returns whether loopback targets are permitted by this revocation checker.
    pub const fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }
}

#[cfg(feature = "psp-http")]
impl RevocationChecker for HttpOcspCrlRevocationChecker {
    fn check_revocation(
        &self,
        input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, CertificateError> {
        let cert = Certificate::from_der(input.certificate_der)
            .map_err(|err| CertificateError::ParseError(format!("leaf DER: {err}")))?;
        let issuer = Certificate::from_der(input.issuer_der)
            .map_err(|err| CertificateError::ParseError(format!("issuer DER: {err}")))?;

        let ocsp_urls = extract_ocsp_urls(&cert)?;
        let mut last_ocsp_err: Option<CertificateError> = None;

        if !ocsp_urls.is_empty() {
            let ocsp_req_der = build_ocsp_request_der(&cert, &issuer)?;
            for url in ocsp_urls.iter().take(MAX_REVOCATION_URLS) {
                match fetch_ocsp_from_url(&self.agent, url, &ocsp_req_der, self.allow_loopback) {
                    Ok(ocsp_der) => match verify_ocsp(&ocsp_der, &cert, &issuer, input.now) {
                        Ok(decision) => return Ok(decision),
                        // Expired nextUpdate or CertStatus::Unknown must fail closed immediately.
                        Err(CertificateError::TrustNotChecked) => {
                            return Err(CertificateError::TrustNotChecked);
                        }
                        Err(err) => {
                            last_ocsp_err = Some(err);
                        }
                    },
                    Err(err) => {
                        last_ocsp_err = Some(err);
                    }
                }
            }
        }

        let crl_urls = extract_crl_distribution_points(&cert)?;
        if crl_urls.is_empty() {
            return Err(last_ocsp_err.unwrap_or_else(|| {
                CertificateError::RevocationCheckFailed(
                    "certificate has neither AIA OCSP nor CDP CRL HTTP(S) URLs".into(),
                )
            }));
        }

        let mut last_crl_err: Option<CertificateError> = None;
        for url in crl_urls.iter().take(MAX_REVOCATION_URLS) {
            match fetch_crl_from_url(&self.agent, url, self.allow_loopback) {
                Ok(crl_der) => match verify_crl(&crl_der, &cert, &issuer, input.now) {
                    Ok(decision) => return Ok(decision),
                    Err(CertificateError::TrustNotChecked) => {
                        return Err(CertificateError::TrustNotChecked);
                    }
                    Err(err) => {
                        last_crl_err = Some(err);
                    }
                },
                Err(err) => {
                    last_crl_err = Some(err);
                }
            }
        }

        Err(last_crl_err.or(last_ocsp_err).unwrap_or_else(|| {
            CertificateError::RevocationCheckFailed("all OCSP and CRL checks failed".into())
        }))
    }
}

/// Alias for [`HttpOcspCrlRevocationChecker`].
#[cfg(feature = "psp-http")]
pub type OcspWithCrlFallbackChecker = HttpOcspCrlRevocationChecker;
