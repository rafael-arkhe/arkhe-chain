#![cfg(feature = "x509")]

use arkhe_pix_bcb_native::certificates::{
    Environment, NativeCertificateError as CertificateError,
    NativeCertificateRegistry as CertificateRegistry, Purpose, RevocationCheckInput,
    RevocationChecker, RevocationDecision,
};
use arkhe_pix_bcb_native::x509::{
    certificate_sha256, extract_crl_distribution_points, extract_ocsp_urls, public_key_sha256,
    CrlOcspRevocationChecker, IcpBrasilPolicy, InMemoryRevocationSource, RevocationEvidence,
    TrustAnchorStore,
};
#[cfg(feature = "psp-http")]
use arkhe_pix_bcb_native::x509::{HttpOcspCrlRevocationChecker, HttpRevocationConfig};
use const_oid::db::rfc5280::{
    ID_AD_OCSP, ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS,
    ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_KP_CLIENT_AUTH, ID_PE_AUTHORITY_INFO_ACCESS,
};
use const_oid::db::rfc5912::ECDSA_WITH_SHA_256;
use const_oid::ObjectIdentifier;
use der::asn1::{BitString, GeneralizedTime, Ia5String, Null, OctetString, UtcTime};
use der::{Encode, EncodePem};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::EncodePublicKey;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
use x509_cert::ext::pkix::certpolicy::PolicyInformation;
use x509_cert::ext::pkix::crl::dp::DistributionPoint;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{
    AccessDescription, AuthorityInfoAccessSyntax, BasicConstraints, CertificatePolicies,
    CrlDistributionPoints, ExtendedKeyUsage, KeyUsage, KeyUsages,
};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate, Version};
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspGeneralizedTime, OcspResponse, OcspResponseStatus,
    ResponderId, ResponseBytes, ResponseData, RevokedInfo, SingleResponse,
};

const NOW: u64 = 1_760_000_000;
const NOT_BEFORE: u64 = NOW - 3_600;
const NOT_AFTER: u64 = NOW + 86_400;
const GOOD_UNTIL: u64 = NOW + 7_200;

const ICP_BRASIL_PIX_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.76.1.2.101.1");
const NON_ICP_BRASIL_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.1");
const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

fn alg_ecdsa_sha256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ECDSA_WITH_SHA_256,
        parameters: None,
    }
}

fn utc(ts: u64) -> Time {
    Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(ts)).unwrap())
}

fn gen_time(ts: u64) -> GeneralizedTime {
    GeneralizedTime::from_unix_duration(Duration::from_secs(ts)).unwrap()
}

fn ext(oid: ObjectIdentifier, critical: bool, value: &impl Encode) -> Extension {
    Extension {
        extn_id: oid,
        critical,
        extn_value: OctetString::new(value.to_der().unwrap()).unwrap(),
    }
}

fn spki_for(key: &SigningKey) -> SubjectPublicKeyInfoOwned {
    let der = key.verifying_key().to_public_key_der().unwrap();
    SubjectPublicKeyInfoOwned::try_from(der.as_bytes()).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_cert(
    serial: u64,
    subject_dn: &str,
    issuer_dn: &str,
    subject_key: &SigningKey,
    issuer_key: &SigningKey,
    not_before: u64,
    not_after: u64,
    extensions: Vec<Extension>,
) -> Certificate {
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(serial),
        signature: alg_ecdsa_sha256(),
        issuer: Name::from_str(issuer_dn).unwrap(),
        validity: Validity {
            not_before: utc(not_before),
            not_after: utc(not_after),
        },
        subject: Name::from_str(subject_dn).unwrap(),
        subject_public_key_info: spki_for(subject_key),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig: DerSignature = issuer_key.sign(&tbs_der);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg_ecdsa_sha256(),
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
    }
}

fn build_crl(
    issuer_dn: &str,
    issuer_key: &SigningKey,
    this_update: u64,
    next_update: Option<u64>,
    revoked_serials: &[u64],
) -> Vec<u8> {
    let revoked_certificates = if revoked_serials.is_empty() {
        None
    } else {
        Some(
            revoked_serials
                .iter()
                .map(|s| RevokedCert {
                    serial_number: SerialNumber::from(*s),
                    revocation_date: utc(this_update),
                    crl_entry_extensions: None,
                })
                .collect(),
        )
    };
    let tbs = TbsCertList {
        version: Version::V2,
        signature: alg_ecdsa_sha256(),
        issuer: Name::from_str(issuer_dn).unwrap(),
        this_update: utc(this_update),
        next_update: next_update.map(utc),
        revoked_certificates,
        crl_extensions: None,
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig: DerSignature = issuer_key.sign(&tbs_der);
    let crl = CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: alg_ecdsa_sha256(),
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
    };
    crl.to_der().unwrap()
}

fn build_ocsp_response(
    leaf: &Certificate,
    issuer: &Certificate,
    issuer_key: &SigningKey,
    status: CertStatus,
    this_update: u64,
    next_update: Option<u64>,
) -> Vec<u8> {
    let issuer_name_der = issuer.tbs_certificate.subject.to_der().unwrap();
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
        issuer_name_hash: OctetString::new(name_hash).unwrap(),
        issuer_key_hash: OctetString::new(key_hash).unwrap(),
        serial_number: leaf.tbs_certificate.serial_number.clone(),
    };

    let single = SingleResponse {
        cert_id,
        cert_status: status,
        this_update: OcspGeneralizedTime(gen_time(this_update)),
        next_update: next_update.map(|t| OcspGeneralizedTime(gen_time(t))),
        single_extensions: None,
    };

    let response_data = ResponseData {
        version: x509_ocsp::Version::V1,
        responder_id: ResponderId::ByName(issuer.tbs_certificate.subject.clone()),
        produced_at: OcspGeneralizedTime(gen_time(this_update)),
        responses: vec![single],
        response_extensions: None,
    };
    let tbs_der = response_data.to_der().unwrap();
    let sig: DerSignature = issuer_key.sign(&tbs_der);

    let basic = BasicOcspResponse {
        tbs_response_data: response_data,
        signature_algorithm: alg_ecdsa_sha256(),
        signature: BitString::from_bytes(sig.as_bytes()).unwrap(),
        certs: None,
    };

    let resp = OcspResponse {
        response_status: OcspResponseStatus::Successful,
        response_bytes: Some(ResponseBytes {
            response_type: ID_PKIX_OCSP_BASIC,
            response: OctetString::new(basic.to_der().unwrap()).unwrap(),
        }),
    };
    resp.to_der().unwrap()
}

struct SyntheticIcpBrasilCa {
    root_cert: Certificate,
    root_der: Vec<u8>,
    root_key: SigningKey,
    root_dn: String,
    inter_cert: Certificate,
    inter_der: Vec<u8>,
    inter_key: SigningKey,
    inter_dn: String,
    anchors: TrustAnchorStore,
}

impl SyntheticIcpBrasilCa {
    fn new() -> Self {
        let root_dn = "CN=AC Raiz ICP-Brasil Test,O=ICP-Brasil,C=BR";
        let inter_dn = "CN=AC Pix Intermediaria Test,O=ICP-Brasil,C=BR";
        let root_key = SigningKey::generate();
        let inter_key = SigningKey::generate();

        let root_cert = build_cert(
            1,
            root_dn,
            root_dn,
            &root_key,
            &root_key,
            NOT_BEFORE,
            NOT_AFTER,
            vec![
                ext(
                    ID_CE_BASIC_CONSTRAINTS,
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: Some(1),
                    },
                ),
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                ),
            ],
        );

        let inter_cert = build_cert(
            2,
            inter_dn,
            root_dn,
            &inter_key,
            &root_key,
            NOT_BEFORE,
            NOT_AFTER,
            vec![
                ext(
                    ID_CE_BASIC_CONSTRAINTS,
                    true,
                    &BasicConstraints {
                        ca: true,
                        path_len_constraint: Some(0),
                    },
                ),
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
                ),
            ],
        );

        let root_der = root_cert.to_der().unwrap();
        let inter_der = inter_cert.to_der().unwrap();
        let mut anchors = TrustAnchorStore::empty();
        anchors.add_root_ca(&root_der).unwrap();
        anchors.add_intermediate_ca(&inter_der).unwrap();

        Self {
            root_cert,
            root_der,
            root_key,
            root_dn: root_dn.to_string(),
            inter_cert,
            inter_der,
            inter_key,
            inter_dn: inter_dn.to_string(),
            anchors,
        }
    }

    fn issue_certpic(&self, serial: u64, key: &SigningKey) -> Certificate {
        build_cert(
            serial,
            "CN=psp-channel.pix.example.br,O=Instituicao Teste,C=BR",
            &self.inter_dn,
            key,
            &self.inter_key,
            NOT_BEFORE,
            NOT_AFTER,
            vec![
                ext(
                    ID_CE_BASIC_CONSTRAINTS,
                    true,
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                ),
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::DigitalSignature.into()),
                ),
                ext(
                    ID_CE_EXT_KEY_USAGE,
                    false,
                    &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
                ),
                ext(
                    ID_CE_CERTIFICATE_POLICIES,
                    false,
                    &CertificatePolicies(vec![PolicyInformation {
                        policy_identifier: ICP_BRASIL_PIX_OID,
                        policy_qualifiers: None,
                    }]),
                ),
            ],
        )
    }

    fn issue_certpia(&self, serial: u64, key: &SigningKey) -> Certificate {
        build_cert(
            serial,
            "CN=spi-signer.pix.example.br,O=Instituicao Teste,C=BR",
            &self.inter_dn,
            key,
            &self.inter_key,
            NOT_BEFORE,
            NOT_AFTER,
            vec![
                ext(
                    ID_CE_BASIC_CONSTRAINTS,
                    true,
                    &BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    },
                ),
                ext(
                    ID_CE_KEY_USAGE,
                    true,
                    &KeyUsage(KeyUsages::DigitalSignature | KeyUsages::NonRepudiation),
                ),
                ext(
                    ID_CE_CERTIFICATE_POLICIES,
                    false,
                    &CertificatePolicies(vec![PolicyInformation {
                        policy_identifier: ICP_BRASIL_PIX_OID,
                        policy_qualifiers: None,
                    }]),
                ),
            ],
        )
    }
}

struct StaticGoodRevocation(u64);

impl RevocationChecker for StaticGoodRevocation {
    fn check_revocation(
        &self,
        _input: &RevocationCheckInput<'_>,
    ) -> Result<RevocationDecision, CertificateError> {
        Ok(RevocationDecision {
            revoked: false,
            good_until: self.0,
        })
    }
}

#[test]
fn parses_der_and_pem_validates_icp_brasil_chain_and_enforces_purpose_segregation() {
    let ca = SyntheticIcpBrasilCa::new();
    let certpic_key = SigningKey::generate();
    let certpia_key = SigningKey::generate();

    let certpic = ca.issue_certpic(100, &certpic_key);
    let certpia = ca.issue_certpia(101, &certpia_key);

    let certpic_der = certpic.to_der().unwrap();
    let certpia_pem = certpia.to_pem(der::pem::LineEnding::LF).unwrap();
    let certpia_der = certpia.to_der().unwrap();

    let crl = build_crl(&ca.inter_dn, &ca.inter_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let root_crl = build_crl(&ca.root_dn, &ca.root_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let inter_fp = certificate_sha256(&ca.inter_der);
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_default_crl(crl)
            .with_cert_evidence(inter_fp, RevocationEvidence::CrlDer(root_crl)),
    ));

    let mut registry = CertificateRegistry::empty();
    let pic_fp = registry
        .register_x509(
            &certpic_der,
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &IcpBrasilPolicy::default(),
            &checker,
            NOW,
        )
        .unwrap();
    let pia_fp = registry
        .register_x509(
            certpia_pem.as_bytes(),
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &IcpBrasilPolicy::default(),
            &checker,
            NOW,
        )
        .unwrap();

    assert_eq!(pic_fp, certificate_sha256(&certpic_der));
    assert_eq!(pia_fp, certificate_sha256(&certpia_der));
    assert_eq!(
        registry.get(&pic_fp).unwrap().public_key_sha256,
        public_key_sha256(&certpic).unwrap()
    );
    assert_eq!(
        registry.get(&pic_fp).unwrap().revocation_good_until,
        Some(GOOD_UNTIL)
    );

    assert_eq!(
        registry.authorize(&pic_fp, Purpose::CertpicChannel, Environment::Pix, NOW),
        Ok(())
    );
    assert_eq!(
        registry.authorize(&pic_fp, Purpose::CertpiaMessage, Environment::Pix, NOW),
        Err(CertificateError::WrongPurpose)
    );
    assert_eq!(
        registry.authorize(&pia_fp, Purpose::CertpiaMessage, Environment::Pix, NOW),
        Ok(())
    );
    assert_eq!(
        registry.authorize(&pia_fp, Purpose::CertpicChannel, Environment::Pix, NOW),
        Err(CertificateError::WrongPurpose)
    );
    // After CRL nextUpdate window expires, authorize fails closed.
    assert_eq!(
        registry.authorize(
            &pic_fp,
            Purpose::CertpicChannel,
            Environment::Pix,
            GOOD_UNTIL
        ),
        Err(CertificateError::TrustNotChecked)
    );
}

#[test]
fn rejects_malformed_self_signed_untrusted_expired_non_icp_and_key_reused_certs() {
    let ca = SyntheticIcpBrasilCa::new();
    let other_ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let good_rev = StaticGoodRevocation(GOOD_UNTIL);

    // 1. Malformed DER / PEM
    let mut reg = CertificateRegistry::empty();
    assert!(matches!(
        reg.register_x509(
            b"not-a-certificate",
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::ParseError(_))
    ));

    // 2. Self-signed leaf certificate
    let self_key = SigningKey::generate();
    let self_signed = build_cert(
        200,
        "CN=self-signed.example.br",
        "CN=self-signed.example.br",
        &self_key,
        &self_key,
        NOT_BEFORE,
        NOT_AFTER,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ),
            ext(
                ID_CE_EXT_KEY_USAGE,
                false,
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            ),
            ext(
                ID_CE_CERTIFICATE_POLICIES,
                false,
                &CertificatePolicies(vec![PolicyInformation {
                    policy_identifier: ICP_BRASIL_PIX_OID,
                    policy_qualifiers: None,
                }]),
            ),
        ],
    );
    assert!(matches!(
        reg.register_x509(
            &self_signed.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::UntrustedChain(_))
    ));

    // 3. Untrusted CA hierarchy
    let foreign_key = SigningKey::generate();
    let foreign_cert = other_ca.issue_certpic(201, &foreign_key);
    assert!(matches!(
        reg.register_x509(
            &foreign_cert.to_der().unwrap(),
            &[&other_ca.inter_der, &other_ca.root_der],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::UntrustedChain(_))
    ));

    // 4. Expired certificate
    let expired_key = SigningKey::generate();
    let expired_cert = ca.issue_certpic(202, &expired_key);
    assert_eq!(
        reg.register_x509(
            &expired_cert.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOT_AFTER,
        ),
        Err(CertificateError::InactiveCertificate)
    );

    // 5. Non-ICP-Brasil certificate policy OID
    let non_icp_key = SigningKey::generate();
    let non_icp_cert = build_cert(
        203,
        "CN=non-icp.example.com",
        &ca.inter_dn,
        &non_icp_key,
        &ca.inter_key,
        NOT_BEFORE,
        NOT_AFTER,
        vec![
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ),
            ext(
                ID_CE_EXT_KEY_USAGE,
                false,
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            ),
            ext(
                ID_CE_CERTIFICATE_POLICIES,
                false,
                &CertificatePolicies(vec![PolicyInformation {
                    policy_identifier: NON_ICP_BRASIL_OID,
                    policy_qualifiers: None,
                }]),
            ),
        ],
    );
    assert!(matches!(
        reg.register_x509(
            &non_icp_cert.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::InvalidPolicy(_))
    ));

    // 6. Wrong key usage for purpose (CERTPIC submitted as CERTPIA and vice-versa)
    let k1 = SigningKey::generate();
    let pic = ca.issue_certpic(204, &k1);
    assert!(matches!(
        reg.register_x509(
            &pic.to_der().unwrap(),
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::InvalidKeyUsage(_))
    ));

    // 7. Key reuse across CERTPIC and CERTPIA (different serials, same public key)
    let shared_key = SigningKey::generate();
    let shared_pic = ca.issue_certpic(205, &shared_key);
    let shared_pia = ca.issue_certpia(206, &shared_key);
    reg.register_x509(
        &shared_pic.to_der().unwrap(),
        &[],
        Purpose::CertpicChannel,
        Environment::Pix,
        &ca.anchors,
        &policy,
        &good_rev,
        NOW,
    )
    .unwrap();
    assert_eq!(
        reg.register_x509(
            &shared_pia.to_der().unwrap(),
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::ReusedCredential)
    );

    // 8. Non-Pix environment rejected
    let k2 = SigningKey::generate();
    let pic2 = ca.issue_certpic(207, &k2);
    assert_eq!(
        reg.register_x509(
            &pic2.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Spb,
            &ca.anchors,
            &policy,
            &good_rev,
            NOW,
        ),
        Err(CertificateError::WrongEnvironment)
    );
}

#[test]
fn crl_and_ocsp_revocation_failure_modes_fail_closed() {
    let ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let key = SigningKey::generate();
    let leaf = ca.issue_certpia(500, &key);
    let leaf_der = leaf.to_der().unwrap();
    let leaf_fp = certificate_sha256(&leaf_der);

    // CRL: revoked serial -> InactiveCertificate
    let revoked_crl = build_crl(
        &ca.inter_dn,
        &ca.inter_key,
        NOW - 60,
        Some(GOOD_UNTIL),
        &[500],
    );
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new().with_default_crl(revoked_crl),
    ));
    let mut reg = CertificateRegistry::empty();
    assert_eq!(
        reg.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::InactiveCertificate)
    );

    // CRL: expired nextUpdate -> TrustNotChecked
    let stale_crl = build_crl(&ca.inter_dn, &ca.inter_key, NOW - 120, Some(NOW - 1), &[]);
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new().with_default_crl(stale_crl),
    ));
    assert_eq!(
        reg.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::TrustNotChecked)
    );

    // CRL: missing nextUpdate -> TrustNotChecked
    let missing_next_crl = build_crl(&ca.inter_dn, &ca.inter_key, NOW - 60, None, &[]);
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new().with_default_crl(missing_next_crl),
    ));
    assert_eq!(
        reg.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::TrustNotChecked)
    );

    // CRL: forged signature -> RevocationCheckFailed
    let attacker_key = SigningKey::generate();
    let forged_crl = build_crl(&ca.inter_dn, &attacker_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new().with_default_crl(forged_crl),
    ));
    assert!(matches!(
        reg.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::RevocationCheckFailed(_))
    ));

    // OCSP: Good -> succeeds (with valid root CRL for intermediate CA)
    let good_ocsp = build_ocsp_response(
        &leaf,
        &ca.inter_cert,
        &ca.inter_key,
        CertStatus::Good(Null),
        NOW - 60,
        Some(GOOD_UNTIL),
    );
    let root_crl = build_crl(&ca.root_dn, &ca.root_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let inter_fp = certificate_sha256(&ca.inter_der);
    let ocsp_checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_cert_evidence(leaf_fp, RevocationEvidence::OcspDer(good_ocsp))
            .with_cert_evidence(inter_fp, RevocationEvidence::CrlDer(root_crl)),
    ));
    let registered_fp = reg
        .register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &ocsp_checker,
            NOW,
        )
        .unwrap();
    assert_eq!(registered_fp, leaf_fp);

    // OCSP: Revoked -> InactiveCertificate
    let revoked_ocsp = build_ocsp_response(
        &leaf,
        &ca.inter_cert,
        &ca.inter_key,
        CertStatus::Revoked(RevokedInfo {
            revocation_time: OcspGeneralizedTime(gen_time(NOW - 30)),
            revocation_reason: None,
        }),
        NOW - 60,
        Some(GOOD_UNTIL),
    );
    let ocsp_checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_cert_evidence(leaf_fp, RevocationEvidence::OcspDer(revoked_ocsp)),
    ));
    let mut reg2 = CertificateRegistry::empty();
    assert_eq!(
        reg2.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &ocsp_checker,
            NOW,
        ),
        Err(CertificateError::InactiveCertificate)
    );

    // OCSP: Unknown -> TrustNotChecked
    let unknown_ocsp = build_ocsp_response(
        &leaf,
        &ca.inter_cert,
        &ca.inter_key,
        CertStatus::Unknown(Null),
        NOW - 60,
        Some(GOOD_UNTIL),
    );
    let ocsp_checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_cert_evidence(leaf_fp, RevocationEvidence::OcspDer(unknown_ocsp)),
    ));
    assert_eq!(
        reg2.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpiaMessage,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &ocsp_checker,
            NOW,
        ),
        Err(CertificateError::TrustNotChecked)
    );
}

#[test]
fn revoked_intermediate_ca_fails_registration_even_when_leaf_is_valid_and_computes_min_good_until()
{
    let ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let key = SigningKey::generate();
    let leaf = ca.issue_certpic(600, &key);
    let leaf_der = leaf.to_der().unwrap();
    let leaf_fp = certificate_sha256(&leaf_der);
    let inter_fp = certificate_sha256(&ca.inter_der);

    let leaf_crl = build_crl(
        &ca.inter_dn,
        &ca.inter_key,
        NOW - 60,
        Some(NOW + 10_000),
        &[],
    );
    // Root CRL revokes intermediate CA serial 2.
    let revoked_inter_crl = build_crl(&ca.root_dn, &ca.root_key, NOW - 60, Some(NOW + 8_000), &[2]);
    let checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_cert_evidence(leaf_fp, RevocationEvidence::CrlDer(leaf_crl.clone()))
            .with_cert_evidence(inter_fp, RevocationEvidence::CrlDer(revoked_inter_crl)),
    ));

    let mut reg = CertificateRegistry::empty();
    assert_eq!(
        reg.register_x509(
            &leaf_der,
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::InactiveCertificate)
    );

    // When both leaf and intermediate are valid, revocation_good_until is min(leaf, inter).
    let inter_good_until = NOW + 3_000;
    let good_inter_crl = build_crl(
        &ca.root_dn,
        &ca.root_key,
        NOW - 60,
        Some(inter_good_until),
        &[],
    );
    let min_checker = CrlOcspRevocationChecker::new(Arc::new(
        InMemoryRevocationSource::new()
            .with_cert_evidence(leaf_fp, RevocationEvidence::CrlDer(leaf_crl))
            .with_cert_evidence(inter_fp, RevocationEvidence::CrlDer(good_inter_crl)),
    ));

    let registered = reg
        .register_x509(
            &leaf_der,
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &ca.anchors,
            &policy,
            &min_checker,
            NOW,
        )
        .unwrap();
    assert_eq!(
        reg.get(&registered).unwrap().revocation_good_until,
        Some(inter_good_until)
    );
}

#[test]
fn trust_anchor_store_loads_operator_override_and_fails_closed_on_empty_bundle() {
    let ca = SyntheticIcpBrasilCa::new();
    let root_pem = ca.root_cert.to_pem(der::pem::LineEnding::LF).unwrap();

    let store = TrustAnchorStore::from_pem_bundle(root_pem.as_bytes()).unwrap();
    assert_eq!(store.root_count(), 1);
    assert!(!store.is_empty());

    // Empty bundle fails closed.
    assert!(matches!(
        TrustAnchorStore::from_pem_bundle(b"# only comments\n"),
        Err(CertificateError::UntrustedChain(_))
    ));

    // File-based override succeeds.
    let tmp_path =
        std::env::temp_dir().join(format!("arkhe-pix-test-roots-{}.pem", std::process::id()));
    std::fs::write(&tmp_path, root_pem.as_bytes()).unwrap();
    let loaded = TrustAnchorStore::with_override_or_default(Some(&tmp_path)).unwrap();
    assert_eq!(loaded.root_count(), 1);
    let _ = std::fs::remove_file(&tmp_path);
}

#[test]
fn bundled_icp_brasil_loads_four_official_iti_roots_with_verified_sha256_fingerprints() {
    let store = TrustAnchorStore::bundled_icp_brasil().unwrap();
    assert_eq!(store.root_count(), 4);
    assert!(!store.is_empty());

    let default_store = TrustAnchorStore::default();
    assert_eq!(default_store.root_count(), 4);

    let via_override = TrustAnchorStore::with_override_or_default(None).unwrap();
    assert_eq!(via_override.root_count(), 4);

    let actual_hex: Vec<String> = store
        .root_fingerprints()
        .into_iter()
        .map(|fp| {
            fp.iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .collect();

    let expected_hex = vec![
        // ICP-Brasilv5.pem
        "CA:A5:3F:C6:09:1C:69:51:88:7C:97:6E:37:8F:6E:F8:9A:A6:37:7C:55:D9:7B:64:75:42:2B:71:ED:7E:9B:17".to_string(),
        // ICP-Brasilv10.pem
        "6E:0B:FF:06:9A:26:99:4C:15:DE:2C:48:88:CC:54:AF:84:88:2E:54:95:B7:FB:F6:6B:E9:CC:FF:EC:74:89:F6".to_string(),
        // ICP-Brasilv11.pem
        "14:06:71:00:58:18:0F:A4:08:1A:AB:3F:24:6F:17:02:42:9C:55:2A:11:FA:31:43:B8:4C:88:CB:3A:B8:E5:E7".to_string(),
        // ICP-Brasilv12.pem
        "D8:47:8E:37:CE:19:C6:90:CF:65:73:81:E6:8F:E6:00:E4:E1:A0:42:53:68:30:F0:68:47:E0:3E:55:4C:4B:01".to_string(),
    ];
    assert_eq!(actual_hex, expected_hex);
}

#[test]
fn empty_trust_anchor_store_has_zero_roots_and_rejects_chain_until_root_added() {
    let ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let leaf_key = SigningKey::generate();
    let leaf = ca.issue_certpic(901, &leaf_key);
    let leaf_der = leaf.to_der().unwrap();

    let mut anchors = TrustAnchorStore::empty();
    assert_eq!(anchors.root_count(), 0);
    assert!(anchors.is_empty());

    let mut reg = CertificateRegistry::empty();
    let err = reg
        .register_x509(
            &leaf_der,
            &[ca.inter_der.as_slice()],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &StaticGoodRevocation(GOOD_UNTIL),
            NOW,
        )
        .unwrap_err();
    assert!(matches!(err, CertificateError::UntrustedChain(_)));

    anchors.add_root_ca(&ca.root_der).unwrap();
    assert_eq!(anchors.root_count(), 1);
    assert!(!anchors.is_empty());

    let fp = reg
        .register_x509(
            &leaf_der,
            &[ca.inter_der.as_slice()],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &StaticGoodRevocation(GOOD_UNTIL),
            NOW,
        )
        .unwrap();
    assert_eq!(fp, certificate_sha256(&leaf_der));
}

fn spawn_mock_http_server(
    expected_requests: usize,
    handler: impl Fn(&str) -> (u16, Vec<u8>) + Send + 'static,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let (status, body) = handler(path);
            let reason = if status == 200 { "OK" } else { "Error" };
            let header = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        }
    });
    (port, handle)
}

fn issue_leaf_with_aia_and_cdp(
    ca: &SyntheticIcpBrasilCa,
    serial: u64,
    key: &SigningKey,
    ocsp_url: &str,
    crl_url: &str,
) -> Certificate {
    let aia = AuthorityInfoAccessSyntax(vec![AccessDescription {
        access_method: ID_AD_OCSP,
        access_location: GeneralName::UniformResourceIdentifier(Ia5String::new(ocsp_url).unwrap()),
    }]);
    let cdp = CrlDistributionPoints(vec![DistributionPoint {
        distribution_point: Some(DistributionPointName::FullName(vec![
            GeneralName::UniformResourceIdentifier(Ia5String::new(crl_url).unwrap()),
        ])),
        reasons: None,
        crl_issuer: None,
    }]);

    build_cert(
        serial,
        "CN=live-revocation.pix.example.br,O=Instituicao Teste,C=BR",
        &ca.root_dn,
        key,
        &ca.root_key,
        NOT_BEFORE,
        NOT_AFTER,
        vec![
            ext(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                &BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                },
            ),
            ext(
                ID_CE_KEY_USAGE,
                true,
                &KeyUsage(KeyUsages::DigitalSignature.into()),
            ),
            ext(
                ID_CE_EXT_KEY_USAGE,
                false,
                &ExtendedKeyUsage(vec![ID_KP_CLIENT_AUTH]),
            ),
            ext(
                ID_CE_CERTIFICATE_POLICIES,
                false,
                &CertificatePolicies(vec![PolicyInformation {
                    policy_identifier: ICP_BRASIL_PIX_OID,
                    policy_qualifiers: None,
                }]),
            ),
            ext(ID_PE_AUTHORITY_INFO_ACCESS, false, &aia),
            ext(ID_CE_CRL_DISTRIBUTION_POINTS, false, &cdp),
        ],
    )
}

#[cfg(feature = "psp-http")]
#[test]
fn cdp_and_aia_drive_live_ocsp_with_crl_fallback_and_fail_closed_on_expired_or_unknown() {
    let ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let mut anchors = TrustAnchorStore::new();
    anchors.add_root_ca(&ca.root_der).unwrap();

    // 1. Live OCSP Good succeeds directly via AIA without falling back to CRL.
    let key1 = SigningKey::generate();
    let (port1, handle1) = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ocsp_url = format!("http://127.0.0.1:{port}/ocsp");
        let crl_url = format!("http://127.0.0.1:{port}/ca.crl");
        let leaf = issue_leaf_with_aia_and_cdp(&ca, 700, &key1, &ocsp_url, &crl_url);
        assert_eq!(extract_ocsp_urls(&leaf).unwrap(), vec![ocsp_url]);
        assert_eq!(
            extract_crl_distribution_points(&leaf).unwrap(),
            vec![crl_url]
        );

        let good_ocsp = build_ocsp_response(
            &leaf,
            &ca.root_cert,
            &ca.root_key,
            CertStatus::Good(Null),
            NOW - 60,
            Some(GOOD_UNTIL),
        );
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("POST /ocsp "));
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                good_ocsp.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&good_ocsp).unwrap();
            stream.flush().unwrap();
        });

        let checker = HttpOcspCrlRevocationChecker::with_config(
            HttpRevocationConfig::new(Duration::from_secs(5)).with_allow_loopback(true),
        )
        .unwrap();
        let mut reg = CertificateRegistry::empty();
        let fp = reg
            .register_x509(
                &leaf.to_der().unwrap(),
                &[],
                Purpose::CertpicChannel,
                Environment::Pix,
                &anchors,
                &policy,
                &checker,
                NOW,
            )
            .unwrap();
        assert_eq!(
            reg.get(&fp).unwrap().revocation_good_until,
            Some(GOOD_UNTIL)
        );
        (port, handle)
    };
    let _ = port1;
    handle1.join().unwrap();

    // 2. OCSP HTTP 503 triggers fallback to CDP CRL and succeeds.
    let key2 = SigningKey::generate();
    let crl_der = build_crl(&ca.root_dn, &ca.root_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let (port2, handle2) = spawn_mock_http_server(2, move |path| {
        if path == "/ocsp" {
            (503, b"service unavailable".to_vec())
        } else if path == "/ca.crl" {
            (200, crl_der.clone())
        } else {
            (404, Vec::new())
        }
    });
    let leaf2 = issue_leaf_with_aia_and_cdp(
        &ca,
        701,
        &key2,
        &format!("http://127.0.0.1:{port2}/ocsp"),
        &format!("http://127.0.0.1:{port2}/ca.crl"),
    );
    let checker = HttpOcspCrlRevocationChecker::with_config(
        HttpRevocationConfig::new(Duration::from_secs(5)).with_allow_loopback(true),
    )
    .unwrap();
    let mut reg2 = CertificateRegistry::empty();
    let fp2 = reg2
        .register_x509(
            &leaf2.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &checker,
            NOW,
        )
        .unwrap();
    assert_eq!(
        reg2.get(&fp2).unwrap().revocation_good_until,
        Some(GOOD_UNTIL)
    );
    handle2.join().unwrap();

    // 3. OCSP CertStatus::Unknown fails closed immediately (TrustNotChecked).
    let key3 = SigningKey::generate();
    let listener3 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port3 = listener3.local_addr().unwrap().port();
    let leaf3 = issue_leaf_with_aia_and_cdp(
        &ca,
        702,
        &key3,
        &format!("http://127.0.0.1:{port3}/ocsp"),
        &format!("http://127.0.0.1:{port3}/ca.crl"),
    );
    let unknown_ocsp = build_ocsp_response(
        &leaf3,
        &ca.root_cert,
        &ca.root_key,
        CertStatus::Unknown(Null),
        NOW - 60,
        Some(GOOD_UNTIL),
    );
    let handle3 = thread::spawn(move || {
        let (mut stream, _) = listener3.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf).unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            unknown_ocsp.len()
        );
        stream.write_all(header.as_bytes()).unwrap();
        stream.write_all(&unknown_ocsp).unwrap();
        stream.flush().unwrap();
    });
    assert_eq!(
        reg2.register_x509(
            &leaf3.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::TrustNotChecked)
    );
    handle3.join().unwrap();

    // 4. OCSP expired nextUpdate fails closed immediately (TrustNotChecked).
    let key4 = SigningKey::generate();
    let listener4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let port4 = listener4.local_addr().unwrap().port();
    let leaf4 = issue_leaf_with_aia_and_cdp(
        &ca,
        703,
        &key4,
        &format!("http://127.0.0.1:{port4}/ocsp"),
        &format!("http://127.0.0.1:{port4}/ca.crl"),
    );
    let expired_ocsp = build_ocsp_response(
        &leaf4,
        &ca.root_cert,
        &ca.root_key,
        CertStatus::Good(Null),
        NOW - 120,
        Some(NOW - 1),
    );
    let handle4 = thread::spawn(move || {
        let (mut stream, _) = listener4.accept().unwrap();
        let mut buf = [0u8; 8192];
        let _ = stream.read(&mut buf).unwrap();
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            expired_ocsp.len()
        );
        stream.write_all(header.as_bytes()).unwrap();
        stream.write_all(&expired_ocsp).unwrap();
        stream.flush().unwrap();
    });
    assert_eq!(
        reg2.register_x509(
            &leaf4.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &checker,
            NOW,
        ),
        Err(CertificateError::TrustNotChecked)
    );
    handle4.join().unwrap();
}

#[cfg(feature = "psp-http")]
#[test]
fn cdp_and_aia_reject_imds_private_ips_userinfo_and_3xx_redirects() {
    use arkhe_pix_bcb_native::x509::{
        HttpCrlRevocationSource, HttpOcspRevocationSource, RevocationSource,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    let ca = SyntheticIcpBrasilCa::new();
    let policy = IcpBrasilPolicy::default();
    let mut anchors = TrustAnchorStore::new();
    anchors.add_root_ca(&ca.root_der).unwrap();

    // 1. Pinned URL constructors reject IMDS, IPv6 IMDS, private IPs, and userinfo immediately.
    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/",
        "http://10.0.0.1/ca.crl",
        "http://user@crl.example/ca.crl",
        "http://metadata.google.internal/computeMetadata/v1/",
    ] {
        assert!(
            HttpCrlRevocationSource::new(blocked, Duration::from_secs(2)).is_err(),
            "HttpCrlRevocationSource::new must reject {blocked}"
        );
        assert!(
            HttpOcspRevocationSource::new(blocked, Duration::from_secs(2)).is_err(),
            "HttpOcspRevocationSource::new must reject {blocked}"
        );
    }

    // 2. Certificates with CDP/AIA pointing to IMDS, IPv6 IMDS, private RFC1918, or userinfo
    //    must be rejected before any network call (even with allow_loopback = true).
    let strict_checker = HttpOcspCrlRevocationChecker::new(Duration::from_secs(2)).unwrap();
    let loopback_checker = HttpOcspCrlRevocationChecker::with_config(
        HttpRevocationConfig::new(Duration::from_secs(2)).with_allow_loopback(true),
    )
    .unwrap();
    let mut reg = CertificateRegistry::empty();

    for (idx, (ocsp_url, crl_url)) in [
        (
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254/latest/meta-data/",
        ),
        ("http://[fd00:ec2::254]/", "http://[fd00:ec2::254]/"),
        ("http://10.0.0.1/ocsp", "http://192.168.1.1/ca.crl"),
        (
            "http://user@crl.example/ocsp",
            "http://user@crl.example/ca.crl",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let key = SigningKey::generate();
        let leaf = issue_leaf_with_aia_and_cdp(&ca, 800 + idx as u64, &key, ocsp_url, crl_url);
        let leaf_der = leaf.to_der().unwrap();
        for checker in [&strict_checker, &loopback_checker] {
            let err = reg
                .register_x509(
                    &leaf_der,
                    &[],
                    Purpose::CertpicChannel,
                    Environment::Pix,
                    &anchors,
                    &policy,
                    checker,
                    NOW,
                )
                .unwrap_err();
            match err {
                CertificateError::RevocationCheckFailed(msg) => {
                    assert!(
                        msg.contains("blocked by anti-SSRF policy"),
                        "expected anti-SSRF policy rejection for ({ocsp_url}, {crl_url}), got: {msg}"
                    );
                }
                other => panic!(
                    "expected RevocationCheckFailed for ({ocsp_url}, {crl_url}), got: {other:?}"
                ),
            }
        }
    }

    // 3. Default production checker (allow_loopback = false) blocks loopback CDP/AIA without connecting.
    let never_hit_loopback = Arc::new(AtomicBool::new(false));
    let blocked_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let blocked_port = blocked_listener.local_addr().unwrap().port();
    blocked_listener.set_nonblocking(true).unwrap();

    let key_lb = SigningKey::generate();
    let leaf_lb = issue_leaf_with_aia_and_cdp(
        &ca,
        850,
        &key_lb,
        &format!("http://127.0.0.1:{blocked_port}/ocsp"),
        &format!("http://127.0.0.1:{blocked_port}/ca.crl"),
    );
    let err_lb = reg
        .register_x509(
            &leaf_lb.to_der().unwrap(),
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &strict_checker,
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err_lb, CertificateError::RevocationCheckFailed(ref m) if m.contains("blocked by anti-SSRF policy")),
        "strict checker must block loopback CDP/AIA; got: {err_lb:?}"
    );
    if blocked_listener.accept().is_ok() {
        never_hit_loopback.store(true, Ordering::SeqCst);
    }
    assert!(
        !never_hit_loopback.load(Ordering::SeqCst),
        "strict checker must never open TCP connection to loopback target"
    );

    // 4. 302 Location redirect from local OCSP/CRL server must be rejected and never followed.
    let redirect_target_hit = Arc::new(AtomicBool::new(false));
    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    target_listener.set_nonblocking(true).unwrap();

    let crl_der = build_crl(&ca.root_dn, &ca.root_key, NOW - 60, Some(GOOD_UNTIL), &[]);
    let target_hit_clone = Arc::clone(&redirect_target_hit);
    let target_crl = crl_der.clone();
    let target_thread = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_millis(600);
        while std::time::Instant::now() < deadline {
            if let Ok((mut stream, _)) = target_listener.accept() {
                target_hit_clone.store(true, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    target_crl.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&target_crl);
                let _ = stream.flush();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });

    let redirect_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let redirect_port = redirect_listener.local_addr().unwrap().port();
    let redirect_thread = thread::spawn(move || {
        // Expect 3 requests: OCSP + CRL from HttpOcspCrlRevocationChecker, plus 1 from HttpCrlRevocationSource.
        for _ in 0..3 {
            let (mut stream, _) = redirect_listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf).unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/followed.crl\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let key_redir = SigningKey::generate();
    let leaf_redir = issue_leaf_with_aia_and_cdp(
        &ca,
        851,
        &key_redir,
        &format!("http://127.0.0.1:{redirect_port}/ocsp"),
        &format!("http://127.0.0.1:{redirect_port}/ca.crl"),
    );
    let leaf_redir_der = leaf_redir.to_der().unwrap();
    let err_redir = reg
        .register_x509(
            &leaf_redir_der,
            &[],
            Purpose::CertpicChannel,
            Environment::Pix,
            &anchors,
            &policy,
            &loopback_checker,
            NOW,
        )
        .unwrap_err();
    assert!(
        matches!(err_redir, CertificateError::RevocationCheckFailed(_)),
        "302 redirect in AIA/CDP must fail closed; got: {err_redir:?}"
    );

    let crl_source = HttpCrlRevocationSource::with_config(
        Some(format!("http://127.0.0.1:{redirect_port}/ca.crl")),
        HttpRevocationConfig::new(Duration::from_secs(2)).with_allow_loopback(true),
    )
    .unwrap();
    let crl_err = crl_source
        .fetch_evidence(&RevocationCheckInput {
            certificate_der: &leaf_redir_der,
            issuer_der: &ca.root_der,
            certificate_sha256: certificate_sha256(&leaf_redir_der),
            now: NOW,
        })
        .unwrap_err();
    assert!(
        matches!(crl_err, CertificateError::RevocationCheckFailed(_)),
        "302 redirect in HttpCrlRevocationSource must fail closed; got: {crl_err:?}"
    );

    redirect_thread.join().unwrap();
    target_thread.join().unwrap();
    assert!(
        !redirect_target_hit.load(Ordering::SeqCst),
        "hardened revocation agent with max_redirects(0) must NEVER follow 3xx redirects"
    );
}

#[test]
fn bundled_icp_brasil_roots_parse_all_four_official_iti_fingerprints() {
    use arkhe_pix_bcb_native::x509::{parse_pem_certificates, BUNDLED_ICP_BRASIL_ROOTS_PEM};

    let parsed = parse_pem_certificates(BUNDLED_ICP_BRASIL_ROOTS_PEM.as_bytes()).unwrap();
    assert_eq!(parsed.len(), 4);

    let store = TrustAnchorStore::icp_brasil_default().unwrap();
    assert_eq!(store.root_count(), 4);

    let actual_fps: Vec<String> = parsed
        .iter()
        .map(|cert| {
            certificate_sha256(&cert.der)
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .collect();

    let expected_fps = [
        // ICP-Brasilv5.pem
        "CA:A5:3F:C6:09:1C:69:51:88:7C:97:6E:37:8F:6E:F8:9A:A6:37:7C:55:D9:7B:64:75:42:2B:71:ED:7E:9B:17",
        // ICP-Brasilv10.pem
        "6E:0B:FF:06:9A:26:99:4C:15:DE:2C:48:88:CC:54:AF:84:88:2E:54:95:B7:FB:F6:6B:E9:CC:FF:EC:74:89:F6",
        // ICP-Brasilv11.pem
        "14:06:71:00:58:18:0F:A4:08:1A:AB:3F:24:6F:17:02:42:9C:55:2A:11:FA:31:43:B8:4C:88:CB:3A:B8:E5:E7",
        // ICP-Brasilv12.pem
        "D8:47:8E:37:CE:19:C6:90:CF:65:73:81:E6:8F:E6:00:E4:E1:A0:42:53:68:30:F0:68:47:E0:3E:55:4C:4B:01",
    ];

    for expected in expected_fps {
        assert!(
            actual_fps.iter().any(|fp| fp == expected),
            "missing official ITI AC-Raiz root fingerprint {expected}; found {actual_fps:?}"
        );
    }
}
