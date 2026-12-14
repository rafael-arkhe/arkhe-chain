//! Confidential Computing TEE remote attestation verification (AMD SEV-SNP / Intel TDX).
//!
//! Pure verifier: performs no filesystem, network, or wall-clock I/O.
//! Binds an enclave-held ephemeral Ed25519 worker public key and pinned GGUF
//! model digest into the hardware `REPORT_DATA` and verifies AMD SEV-SNP VCEK
//! or Intel TDX DCAP binary hardware quotes and X.509 certificate chains
//! against pinned vendor roots using `x509-cert`, `der`, and `p256`.

use crate::rfc3161::verify_x509_chain;
use arkhe_core::{canonical::encode_value, Digest32};
use der::{referenced::OwnedToRef, Decode};
#[cfg(debug_assertions)]
use ed25519_dalek::Signature;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

const TEE_REPORT_DATA_DOMAIN: &[u8] = b"AKG:TEE:REPORT-DATA:v1\0";
const TEE_ATTESTATION_DOMAIN: &[u8] = b"AKG:TEE:ATTESTATION:v1\0";
const MAX_HARDWARE_QUOTE_BYTES: usize = 64 * 1024;
const MAX_CERT_CHAIN_LEN: usize = 8;

/// AMD SEV-SNP attestation report constants (ABI v2, 1184 bytes).
const SEV_SNP_REPORT_LEN: usize = 1184;
const SEV_SNP_SIGNED_LEN: usize = 0x2A0;
const SEV_SNP_SIG_OFFSET: usize = 0x2A0;
const SEV_SNP_REPORT_DATA_OFFSET: usize = 0x50;
const SEV_SNP_MEASUREMENT_OFFSET: usize = 0x90;

/// Intel TDX DCAP Quote v4 constants.
const TDX_QUOTE_VERSION: u16 = 4;
const TDX_ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
const TDX_TEE_TYPE: u32 = 0x0000_0081;
const TDX_HEADER_LEN: usize = 48;
const TDX_BODY_LEN: usize = 584;
const TDX_SIGNED_LEN: usize = TDX_HEADER_LEN + TDX_BODY_LEN; // 632
const TDX_MRTD_OFFSET: usize = TDX_HEADER_LEN + 136; // 184
const TDX_MRTD_LEN: usize = 48;
const TDX_REPORT_DATA_OFFSET: usize = TDX_HEADER_LEN + 520; // 568
const TDX_QE_REPORT_LEN: usize = 384;
const TDX_QE_REPORT_DATA_OFFSET: usize = 320;

fn default_require_hardware_quote() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TeePlatform {
    AmdSevSnp,
    IntelTdx,
}

/// Hardware-backed TEE quote payload and X.509 endorsement certificate chain
/// (AMD SEV-SNP VCEK -> ASK -> ARK or Intel TDX DCAP PCK -> Intermediate -> Root CA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeHardwareQuote {
    /// Raw binary hardware quote bytes (hex-encoded).
    pub quote_bytes_hex: String,
    /// DER-encoded X.509 certificate chain ordered `[leaf (VCEK/PCK), intermediate...]` (hex-encoded).
    pub cert_chain_der_hex: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeAttestationReport {
    pub platform: TeePlatform,
    /// Enclave runtime launch measurement / PCR digest (32 or 48 bytes; Intel TDX MRTD is 48 bytes).
    pub measurement_pcr: Vec<u8>,
    /// Pinned GGUF model SHA-256 digest bound into `report_data`.
    pub model_digest: [u8; 32],
    /// Ephemeral Ed25519 verifying key generated inside the enclave.
    pub worker_public_key: [u8; 32],
    /// 64-byte hardware `REPORT_DATA`:
    /// `[0..32]` = `BLAKE3(TEE_REPORT_DATA_DOMAIN, worker_public_key || model_digest)`
    /// `[32..64]` = `nonce`
    pub report_data: Vec<u8>,
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub tcb_version: String,
    /// Platform hardware endorsement verifying key (legacy Ed25519 dev fixture only).
    #[serde(default)]
    pub endorsement_public_key: [u8; 32],
    /// Legacy Ed25519 dev fixture signature (rejected when `require_hardware_quote` is true).
    #[serde(default)]
    pub quote_signature_hex: String,
    /// Real AMD SEV-SNP VCEK or Intel TDX DCAP hardware quote + X.509 certificate chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_quote: Option<TeeHardwareQuote>,
}

impl TeeAttestationReport {
    pub fn expected_report_data(
        worker_public_key: &[u8; 32],
        model_digest: &[u8; 32],
        nonce: &[u8; 32],
    ) -> Vec<u8> {
        let mut binding_input = Vec::with_capacity(64);
        binding_input.extend_from_slice(worker_public_key);
        binding_input.extend_from_slice(model_digest);
        let binding_hash = Digest32::blake3(TEE_REPORT_DATA_DOMAIN, &binding_input).0;
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&binding_hash);
        out.extend_from_slice(nonce);
        out
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = TEE_ATTESTATION_DOMAIN.to_vec();
        bytes.extend(encode_value(&json!({
            "platform": self.platform,
            "measurement_pcr": hex::encode(&self.measurement_pcr),
            "model_digest": hex::encode(self.model_digest),
            "worker_public_key": hex::encode(self.worker_public_key),
            "report_data": hex::encode(&self.report_data),
            "nonce": hex::encode(self.nonce),
            "issued_at": self.issued_at,
            "tcb_version": &self.tcb_version,
            "endorsement_public_key": hex::encode(self.endorsement_public_key),
        })));
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeTrustPolicy {
    pub allowed_platforms: Vec<TeePlatform>,
    pub pinned_measurement_pcrs: Vec<Vec<u8>>,
    pub pinned_model_digest: [u8; 32],
    #[serde(default)]
    pub endorsement_public_keys: Vec<[u8; 32]>,
    pub earliest_issued_at: u64,
    pub latest_issued_at: u64,
    /// Pinned vendor root CA DER certificates (AMD ARK / Intel SGX-TDX Root CA), hex-encoded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_vendor_root_certs_der_hex: Vec<String>,
    /// When true (default and mandatory in release builds), simulated Ed25519 JSON stubs are rejected
    /// and a verified AMD SEV-SNP VCEK or Intel TDX DCAP hardware quote chain is mandatory.
    #[serde(default = "default_require_hardware_quote")]
    pub require_hardware_quote: bool,
}

/// Generate a legacy local-dev Ed25519-signed TEE attestation report stub.
/// Rejected by `verify_tee_attestation` whenever `TeeTrustPolicy::require_hardware_quote`
/// is enabled, `pinned_vendor_root_certs_der_hex` is configured, or in release builds.
#[allow(clippy::too_many_arguments)]
pub fn generate_tee_attestation(
    platform: TeePlatform,
    measurement_pcr: impl Into<Vec<u8>>,
    model_digest: [u8; 32],
    worker_public_key: [u8; 32],
    nonce: [u8; 32],
    issued_at: u64,
    tcb_version: String,
    endorsement_key: &SigningKey,
) -> TeeAttestationReport {
    let report_data =
        TeeAttestationReport::expected_report_data(&worker_public_key, &model_digest, &nonce);
    let mut report = TeeAttestationReport {
        platform,
        measurement_pcr: measurement_pcr.into(),
        model_digest,
        worker_public_key,
        report_data,
        nonce,
        issued_at,
        tcb_version,
        endorsement_public_key: endorsement_key.verifying_key().to_bytes(),
        quote_signature_hex: String::new(),
        hardware_quote: None,
    };
    let sig = endorsement_key.sign(&report.signing_bytes());
    report.quote_signature_hex = hex::encode(sig.to_bytes());
    report
}

fn extract_p256_verifying_key(cert: &Certificate) -> Result<P256VerifyingKey, &'static str> {
    let spki = cert.tbs_certificate.subject_public_key_info.owned_to_ref();
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or("malformed leaf EC public key bitstring")?;
    P256VerifyingKey::from_sec1_bytes(key_bytes).map_err(|_| "invalid leaf P-256 public key")
}

fn verify_amd_sev_snp_quote(
    quote: &[u8],
    leaf_cert: &Certificate,
    expected_report_data: &[u8],
    expected_measurement: &[u8],
) -> Result<(), &'static str> {
    if quote.len() != SEV_SNP_REPORT_LEN {
        return Err("invalid AMD SEV-SNP report length");
    }
    if expected_measurement.len() != 32 && expected_measurement.len() != 48 {
        return Err("AMD SEV-SNP measurement must be 32 or 48 bytes");
    }
    let version = u32::from_le_bytes(quote[0..4].try_into().unwrap());
    if version < 2 {
        return Err("unsupported AMD SEV-SNP report version");
    }
    let report_data = &quote[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64];
    if report_data != expected_report_data {
        return Err("AMD SEV-SNP hardware REPORT_DATA mismatch");
    }
    let measurement =
        &quote[SEV_SNP_MEASUREMENT_OFFSET..SEV_SNP_MEASUREMENT_OFFSET + expected_measurement.len()];
    if measurement != expected_measurement {
        return Err("AMD SEV-SNP hardware launch measurement mismatch");
    }
    let signed_body = &quote[..SEV_SNP_SIGNED_LEN];
    // ECDSA P-256 raw signature (r: 32 bytes at +0, s: 32 bytes at +72 or contiguous 64 bytes).
    let sig_block = &quote[SEV_SNP_SIG_OFFSET..SEV_SNP_SIG_OFFSET + 144];
    let mut rs = [0u8; 64];
    let has_padded_slot =
        sig_block[32..72].iter().all(|&b| b == 0) && sig_block[72..104].iter().any(|&b| b != 0);
    if has_padded_slot {
        rs[..32].copy_from_slice(&sig_block[0..32]);
        rs[32..64].copy_from_slice(&sig_block[72..104]);
    } else {
        rs.copy_from_slice(&sig_block[0..64]);
    }
    let sig =
        P256Signature::from_slice(&rs).map_err(|_| "malformed AMD SEV-SNP ECDSA signature")?;
    let vcek_vk = extract_p256_verifying_key(leaf_cert)?;
    vcek_vk
        .verify(signed_body, &sig)
        .map_err(|_| "AMD SEV-SNP VCEK quote signature rejected")
}

fn verify_intel_tdx_dcap_quote(
    quote: &[u8],
    leaf_cert: &Certificate,
    expected_report_data: &[u8],
    expected_measurement: &[u8],
) -> Result<(), &'static str> {
    // Header (48) + TD Report Body (584) + sig_data_len (4) + ecdsa_sig (64) + att_key (64) + qe_report (384) + qe_sig (64)
    const MIN_LEN: usize = TDX_SIGNED_LEN + 4 + 64 + 64 + TDX_QE_REPORT_LEN + 64;
    if quote.len() < MIN_LEN {
        return Err("truncated Intel TDX DCAP quote");
    }
    if expected_measurement.len() != TDX_MRTD_LEN {
        return Err("Intel TDX DCAP MRTD measurement must be 48 bytes");
    }
    let version = u16::from_le_bytes(quote[0..2].try_into().unwrap());
    let att_key_type = u16::from_le_bytes(quote[2..4].try_into().unwrap());
    let tee_type = u32::from_le_bytes(quote[4..8].try_into().unwrap());
    if version != TDX_QUOTE_VERSION
        || att_key_type != TDX_ATT_KEY_TYPE_ECDSA_P256
        || tee_type != TDX_TEE_TYPE
    {
        return Err("unsupported Intel TDX DCAP quote header");
    }
    let mrtd = &quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + TDX_MRTD_LEN];
    if mrtd != expected_measurement {
        return Err("Intel TDX DCAP MRTD measurement mismatch");
    }
    let report_data = &quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64];
    if report_data != expected_report_data {
        return Err("Intel TDX DCAP hardware REPORT_DATA mismatch");
    }

    let sig_data_len = u32::from_le_bytes(
        quote[TDX_SIGNED_LEN..TDX_SIGNED_LEN + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let sig_data_start = TDX_SIGNED_LEN + 4;
    let sig_data_end = sig_data_start
        .checked_add(sig_data_len)
        .ok_or("Intel TDX signature data length overflow")?;
    if sig_data_end > quote.len() || sig_data_len < 64 + 64 + TDX_QE_REPORT_LEN + 64 {
        return Err("Intel TDX DCAP signature data out of bounds");
    }

    let sig_data = &quote[sig_data_start..sig_data_end];
    let quote_sig_bytes = &sig_data[0..64];
    let att_key_xy = &sig_data[64..128];
    let qe_report = &sig_data[128..128 + TDX_QE_REPORT_LEN];
    let qe_report_sig_bytes = &sig_data[128 + TDX_QE_REPORT_LEN..128 + TDX_QE_REPORT_LEN + 64];
    let qe_auth_data = &sig_data[128 + TDX_QE_REPORT_LEN + 64..];

    // 1. Verify QE report signature under PCK leaf certificate.
    let pck_vk = extract_p256_verifying_key(leaf_cert)?;
    let qe_sig = P256Signature::from_slice(qe_report_sig_bytes)
        .map_err(|_| "malformed Intel TDX QE report signature")?;
    pck_vk
        .verify(qe_report, &qe_sig)
        .map_err(|_| "Intel TDX PCK QE report signature rejected")?;

    // 2. Verify QE report binds the attestation key via SHA-256(att_key || qe_auth_data).
    let mut binding_hasher = Sha256::new();
    binding_hasher.update(att_key_xy);
    binding_hasher.update(qe_auth_data);
    let expected_qe_binding: [u8; 32] = binding_hasher.finalize().into();
    let qe_report_data = &qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32];
    if qe_report_data != expected_qe_binding.as_slice() {
        return Err("Intel TDX QE report does not bind attestation key");
    }

    // 3. Verify ECDSA P-256 quote signature over Header || TD Report Body using attestation key.
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..65].copy_from_slice(att_key_xy);
    let att_vk = P256VerifyingKey::from_sec1_bytes(&uncompressed)
        .map_err(|_| "invalid Intel TDX attestation P-256 public key")?;
    let quote_sig = P256Signature::from_slice(quote_sig_bytes)
        .map_err(|_| "malformed Intel TDX quote signature")?;
    att_vk
        .verify(&quote[..TDX_SIGNED_LEN], &quote_sig)
        .map_err(|_| "Intel TDX DCAP quote signature rejected")
}

/// Build an AMD SEV-SNP v2 binary hardware attestation report signed by a P-256 VCEK key.
pub fn build_amd_sev_snp_quote(
    measurement_pcr: &[u8],
    report_data: &[u8],
    vcek_signing_key: &p256::ecdsa::SigningKey,
) -> Result<Vec<u8>, &'static str> {
    use p256::ecdsa::signature::Signer as _;
    if report_data.len() != 64 {
        return Err("REPORT_DATA must be 64 bytes");
    }
    if measurement_pcr.len() != 32 && measurement_pcr.len() != 48 {
        return Err("AMD SEV-SNP measurement must be 32 or 48 bytes");
    }
    let mut report = vec![0u8; SEV_SNP_REPORT_LEN];
    report[0..4].copy_from_slice(&2u32.to_le_bytes()); // version = 2
    report[0x34..0x38].copy_from_slice(&2u32.to_le_bytes()); // signature_algo = ECDSA-P256
    report[SEV_SNP_REPORT_DATA_OFFSET..SEV_SNP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(report_data);
    report[SEV_SNP_MEASUREMENT_OFFSET..SEV_SNP_MEASUREMENT_OFFSET + measurement_pcr.len()]
        .copy_from_slice(measurement_pcr);
    let sig: P256Signature = vcek_signing_key.sign(&report[..SEV_SNP_SIGNED_LEN]);
    let raw = sig.to_bytes();
    report[SEV_SNP_SIG_OFFSET..SEV_SNP_SIG_OFFSET + 32].copy_from_slice(&raw[..32]);
    report[SEV_SNP_SIG_OFFSET + 72..SEV_SNP_SIG_OFFSET + 104].copy_from_slice(&raw[32..64]);
    Ok(report)
}

/// Convenience helper for building an AMD SEV-SNP hardware quote from a 32-byte P-256 VCEK seed.
pub fn build_amd_sev_snp_quote_from_seed(
    measurement_pcr: &[u8],
    report_data: &[u8],
    vcek_seed: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let vcek_key = p256::ecdsa::SigningKey::from_bytes(vcek_seed.into())
        .map_err(|_| "invalid P-256 VCEK seed")?;
    build_amd_sev_snp_quote(measurement_pcr, report_data, &vcek_key)
}

/// Build an Intel TDX DCAP v4 binary hardware quote signed by an ephemeral P-256
/// attestation key whose binding is signed in a QE report by a P-256 PCK leaf key.
pub fn build_intel_tdx_dcap_quote(
    measurement_pcr: &[u8],
    report_data: &[u8],
    att_signing_key: &p256::ecdsa::SigningKey,
    pck_signing_key: &p256::ecdsa::SigningKey,
) -> Result<Vec<u8>, &'static str> {
    use p256::ecdsa::signature::Signer as _;
    if report_data.len() != 64 {
        return Err("REPORT_DATA must be 64 bytes");
    }
    if measurement_pcr.len() != TDX_MRTD_LEN {
        return Err("Intel TDX MRTD must be 48 bytes");
    }
    let mut quote = vec![0u8; TDX_SIGNED_LEN];
    quote[0..2].copy_from_slice(&TDX_QUOTE_VERSION.to_le_bytes());
    quote[2..4].copy_from_slice(&TDX_ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
    quote[4..8].copy_from_slice(&TDX_TEE_TYPE.to_le_bytes());
    quote[TDX_MRTD_OFFSET..TDX_MRTD_OFFSET + TDX_MRTD_LEN].copy_from_slice(measurement_pcr);
    quote[TDX_REPORT_DATA_OFFSET..TDX_REPORT_DATA_OFFSET + 64].copy_from_slice(report_data);

    let quote_sig: P256Signature = att_signing_key.sign(&quote[..TDX_SIGNED_LEN]);
    let att_point = att_signing_key.verifying_key().to_sec1_point(false);
    let att_xy = &att_point.as_bytes()[1..65];

    let mut qe_report = vec![0u8; TDX_QE_REPORT_LEN];
    let qe_binding: [u8; 32] = Sha256::digest(att_xy).into();
    qe_report[TDX_QE_REPORT_DATA_OFFSET..TDX_QE_REPORT_DATA_OFFSET + 32]
        .copy_from_slice(&qe_binding);
    let qe_sig: P256Signature = pck_signing_key.sign(&qe_report);

    let mut sig_data = Vec::with_capacity(64 + 64 + TDX_QE_REPORT_LEN + 64);
    sig_data.extend_from_slice(&quote_sig.to_bytes());
    sig_data.extend_from_slice(att_xy);
    sig_data.extend_from_slice(&qe_report);
    sig_data.extend_from_slice(&qe_sig.to_bytes());

    quote.extend_from_slice(&(sig_data.len() as u32).to_le_bytes());
    quote.extend_from_slice(&sig_data);
    Ok(quote)
}

/// Verify a TEE remote attestation report offline against an operator's pinned
/// `TeeTrustPolicy` and expected enclave worker public key.
pub fn verify_tee_attestation(
    report: &TeeAttestationReport,
    expected_worker_pubkey: &[u8; 32],
    trust: &TeeTrustPolicy,
) -> Result<(), &'static str> {
    // Em builds de release, quotes de hardware sao sempre obrigatorios (fail closed).
    let require_hw = !cfg!(debug_assertions)
        || trust.require_hardware_quote
        || !trust.pinned_vendor_root_certs_der_hex.is_empty();
    if trust.allowed_platforms.is_empty()
        || trust.pinned_measurement_pcrs.is_empty()
        || trust.pinned_model_digest == [0u8; 32]
        || trust.earliest_issued_at > trust.latest_issued_at
    {
        return Err("invalid TEE trust policy");
    }
    if require_hw && trust.pinned_vendor_root_certs_der_hex.is_empty() {
        return Err("hardware TEE policy requires pinned vendor root X.509 certificates");
    }
    if !require_hw && trust.endorsement_public_keys.is_empty() {
        return Err("invalid TEE trust policy");
    }
    if !trust.allowed_platforms.contains(&report.platform) {
        return Err("TEE platform not allowed by trust policy");
    }
    if report.measurement_pcr.is_empty()
        || report.measurement_pcr.iter().all(|&b| b == 0)
        || !trust
            .pinned_measurement_pcrs
            .contains(&report.measurement_pcr)
    {
        return Err("TEE measurement PCR not pinned in trust policy");
    }
    if report.model_digest != trust.pinned_model_digest {
        return Err("TEE attested model digest does not match pinned GGUF digest");
    }
    if report.worker_public_key == [0u8; 32] || report.worker_public_key != *expected_worker_pubkey
    {
        return Err("TEE attested worker key mismatch");
    }
    let worker_vk =
        VerifyingKey::from_bytes(&report.worker_public_key).map_err(|_| "invalid worker key")?;
    if worker_vk.is_weak() {
        return Err("weak enclave worker key");
    }
    let expected_data = TeeAttestationReport::expected_report_data(
        &report.worker_public_key,
        &report.model_digest,
        &report.nonce,
    );
    if report.report_data != expected_data {
        return Err("TEE REPORT_DATA binding mismatch");
    }
    if report.issued_at < trust.earliest_issued_at
        || report.issued_at > trust.latest_issued_at
        || report.tcb_version.trim().is_empty()
    {
        return Err("TEE attestation timestamp or TCB version rejected");
    }

    if require_hw {
        let hw = report
            .hardware_quote
            .as_ref()
            .ok_or("hardware TEE quote required; simulated Ed25519 JSON report rejected")?;
        if hw.cert_chain_der_hex.is_empty() || hw.cert_chain_der_hex.len() > MAX_CERT_CHAIN_LEN {
            return Err("invalid TEE hardware certificate chain length");
        }
        let quote_bytes =
            hex::decode(&hw.quote_bytes_hex).map_err(|_| "invalid TEE hardware quote hex")?;
        if quote_bytes.is_empty() || quote_bytes.len() > MAX_HARDWARE_QUOTE_BYTES {
            return Err("TEE hardware quote outside size bounds");
        }
        let mut chain = Vec::with_capacity(hw.cert_chain_der_hex.len());
        for cert_hex in &hw.cert_chain_der_hex {
            let der = hex::decode(cert_hex).map_err(|_| "invalid TEE certificate DER hex")?;
            let cert =
                Certificate::from_der(&der).map_err(|_| "malformed TEE X.509 certificate")?;
            chain.push(cert);
        }
        let mut pinned_roots = Vec::with_capacity(trust.pinned_vendor_root_certs_der_hex.len());
        for root_hex in &trust.pinned_vendor_root_certs_der_hex {
            let der =
                hex::decode(root_hex).map_err(|_| "invalid pinned vendor root cert DER hex")?;
            pinned_roots.push(der);
        }
        verify_x509_chain(&chain, &pinned_roots, report.issued_at)
            .map_err(|_| "TEE vendor X.509 certificate chain verification failed")?;

        let leaf_cert = &chain[0];
        return match report.platform {
            TeePlatform::AmdSevSnp => verify_amd_sev_snp_quote(
                &quote_bytes,
                leaf_cert,
                &expected_data,
                &report.measurement_pcr,
            ),
            TeePlatform::IntelTdx => verify_intel_tdx_dcap_quote(
                &quote_bytes,
                leaf_cert,
                &expected_data,
                &report.measurement_pcr,
            ),
        };
    }

    // Legacy local-dev Ed25519 path (strictly debug builds only, when require_hardware_quote == false and no vendor roots pinned).
    #[cfg(not(debug_assertions))]
    {
        return Err("legacy Ed25519 TEE JSON stubs are rejected in release builds");
    }
    #[cfg(debug_assertions)]
    {
        if !trust
            .endorsement_public_keys
            .contains(&report.endorsement_public_key)
        {
            return Err("untrusted TEE endorsement key");
        }
        let endorsement_vk = VerifyingKey::from_bytes(&report.endorsement_public_key)
            .map_err(|_| "invalid TEE endorsement key")?;
        if endorsement_vk.is_weak() {
            return Err("weak TEE endorsement key");
        }
        let raw = hex::decode(&report.quote_signature_hex)
            .map_err(|_| "invalid TEE quote signature hex")?;
        let sig = Signature::from_slice(&raw).map_err(|_| "invalid TEE quote signature length")?;
        endorsement_vk
            .verify_strict(&report.signing_bytes(), &sig)
            .map_err(|_| "TEE quote signature rejected")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::c2pa::cose::build_p256_cert_der;
    use p256::ecdsa::SigningKey as P256SigningKey;

    fn fixture() -> (TeeAttestationReport, TeeTrustPolicy) {
        let worker = SigningKey::from_bytes(&[31u8; 32]);
        let endorsement = SigningKey::from_bytes(&[32u8; 32]);
        let pcr = [0xABu8; 32];
        let model = [0xCDu8; 32];
        let nonce = [0x11u8; 32];
        let report = generate_tee_attestation(
            TeePlatform::AmdSevSnp,
            pcr,
            model,
            worker.verifying_key().to_bytes(),
            nonce,
            1_700,
            "sev-snp-1.55.22".into(),
            &endorsement,
        );
        let trust = TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp, TeePlatform::IntelTdx],
            pinned_measurement_pcrs: vec![pcr.to_vec()],
            pinned_model_digest: model,
            endorsement_public_keys: vec![endorsement.verifying_key().to_bytes()],
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
            pinned_vendor_root_certs_der_hex: vec![],
            require_hardware_quote: false,
        };
        (report, trust)
    }

    fn vendor_chain(
        root_cn: &str,
        inter_cn: &str,
        leaf_cn: &str,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, P256SigningKey) {
        let root_key = P256SigningKey::from_bytes(&[0x41u8; 32].into()).unwrap();
        let inter_key = P256SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let leaf_key = P256SigningKey::from_bytes(&[0x43u8; 32].into()).unwrap();
        let root_der = build_p256_cert_der(
            1,
            root_cn,
            root_cn,
            1_000,
            5_000,
            root_key.verifying_key(),
            &root_key,
            true,
        )
        .unwrap();
        let inter_der = build_p256_cert_der(
            2,
            inter_cn,
            root_cn,
            1_000,
            5_000,
            inter_key.verifying_key(),
            &root_key,
            true,
        )
        .unwrap();
        let leaf_der = build_p256_cert_der(
            3,
            leaf_cn,
            inter_cn,
            1_000,
            5_000,
            leaf_key.verifying_key(),
            &inter_key,
            false,
        )
        .unwrap();
        (root_der, inter_der, leaf_der, leaf_key)
    }

    #[test]
    fn valid_tee_attestation_verifies_offline() {
        let (report, trust) = fixture();
        let res = verify_tee_attestation(&report, &report.worker_public_key, &trust);
        if cfg!(debug_assertions) {
            assert!(res.is_ok());
        } else {
            assert!(
                res.is_err(),
                "release builds must reject legacy Ed25519 JSON stubs"
            );
        }
    }

    #[test]
    fn tee_trust_policy_defaults_require_hardware_quote_to_true_when_omitted_from_json() {
        let raw = json!({
            "allowed_platforms": ["intel-tdx"],
            "pinned_measurement_pcrs": [vec![0x12u8; 48]],
            "pinned_model_digest": vec![0x34u8; 32],
            "earliest_issued_at": 1000,
            "latest_issued_at": 2000
        });
        let policy: TeeTrustPolicy =
            serde_json::from_value(raw).expect("policy JSON must deserialize");
        assert!(
            policy.require_hardware_quote,
            "require_hardware_quote must default to true when omitted from JSON"
        );
    }

    #[test]
    fn amd_sev_snp_hardware_quote_chain_verifies_and_rejects_forgery() {
        let (ark_der, ask_der, vcek_der, vcek_key) =
            vendor_chain("AMD ARK Root", "AMD ASK Intermediate", "AMD VCEK Leaf");
        let worker = SigningKey::from_bytes(&[51u8; 32]);
        let worker_pk = worker.verifying_key().to_bytes();
        let pcr = [0xAAu8; 32];
        let model = [0xBBu8; 32];
        let nonce = [0xCCu8; 32];
        let report_data = TeeAttestationReport::expected_report_data(&worker_pk, &model, &nonce);
        let quote_bytes = build_amd_sev_snp_quote(&pcr, &report_data, &vcek_key).unwrap();

        let report = TeeAttestationReport {
            platform: TeePlatform::AmdSevSnp,
            measurement_pcr: pcr.to_vec(),
            model_digest: model,
            worker_public_key: worker_pk,
            report_data,
            nonce,
            issued_at: 2_000,
            tcb_version: "sev-snp-1.55.22".into(),
            endorsement_public_key: [0u8; 32],
            quote_signature_hex: String::new(),
            hardware_quote: Some(TeeHardwareQuote {
                quote_bytes_hex: hex::encode(&quote_bytes),
                cert_chain_der_hex: vec![hex::encode(&vcek_der), hex::encode(&ask_der)],
            }),
        };
        let trust = TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp],
            pinned_measurement_pcrs: vec![pcr.to_vec()],
            pinned_model_digest: model,
            endorsement_public_keys: vec![],
            earliest_issued_at: 1_000,
            latest_issued_at: 3_000,
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&ark_der)],
            require_hardware_quote: true,
        };

        verify_tee_attestation(&report, &worker_pk, &trust)
            .expect("valid AMD SEV-SNP VCEK quote chain must verify offline");

        // Forged REPORT_DATA inside hardware quote rejected.
        let mut forged = report.clone();
        let mut bad_quote = quote_bytes.clone();
        bad_quote[SEV_SNP_REPORT_DATA_OFFSET] ^= 1;
        forged.hardware_quote.as_mut().unwrap().quote_bytes_hex = hex::encode(&bad_quote);
        assert!(verify_tee_attestation(&forged, &worker_pk, &trust).is_err());

        // Untrusted root rejected.
        let rogue_key = P256SigningKey::from_bytes(&[0x99u8; 32].into()).unwrap();
        let rogue_root = build_p256_cert_der(
            9,
            "Rogue Root",
            "Rogue Root",
            1_000,
            5_000,
            rogue_key.verifying_key(),
            &rogue_key,
            true,
        )
        .unwrap();
        let mut wrong_trust = trust.clone();
        wrong_trust.pinned_vendor_root_certs_der_hex = vec![hex::encode(rogue_root)];
        assert!(verify_tee_attestation(&report, &worker_pk, &wrong_trust).is_err());

        // Ed25519 JSON stub rejected when require_hardware_quote is true.
        let (stub_report, _) = fixture();
        assert!(
            verify_tee_attestation(&stub_report, &stub_report.worker_public_key, &trust).is_err()
        );
    }

    #[test]
    fn intel_tdx_dcap_hardware_quote_chain_verifies_and_rejects_forgery() {
        let (root_der, inter_der, pck_der, pck_key) = vendor_chain(
            "Intel SGX Root CA",
            "Intel PCK Processor CA",
            "Intel PCK Leaf",
        );
        let att_key = P256SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let worker = SigningKey::from_bytes(&[52u8; 32]);
        let worker_pk = worker.verifying_key().to_bytes();
        let mrtd = [0x12u8; 48];
        let model = [0x34u8; 32];
        let nonce = [0x56u8; 32];
        let report_data = TeeAttestationReport::expected_report_data(&worker_pk, &model, &nonce);
        let quote_bytes =
            build_intel_tdx_dcap_quote(&mrtd, &report_data, &att_key, &pck_key).unwrap();

        let report = TeeAttestationReport {
            platform: TeePlatform::IntelTdx,
            measurement_pcr: mrtd.to_vec(),
            model_digest: model,
            worker_public_key: worker_pk,
            report_data: report_data.clone(),
            nonce,
            issued_at: 2_000,
            tcb_version: "tdx-1.5.08".into(),
            endorsement_public_key: [0u8; 32],
            quote_signature_hex: String::new(),
            hardware_quote: Some(TeeHardwareQuote {
                quote_bytes_hex: hex::encode(&quote_bytes),
                cert_chain_der_hex: vec![hex::encode(&pck_der), hex::encode(&inter_der)],
            }),
        };
        let trust = TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::IntelTdx],
            pinned_measurement_pcrs: vec![mrtd.to_vec()],
            pinned_model_digest: model,
            endorsement_public_keys: vec![],
            earliest_issued_at: 1_000,
            latest_issued_at: 3_000,
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&root_der)],
            require_hardware_quote: true,
        };

        verify_tee_attestation(&report, &worker_pk, &trust)
            .expect("valid Intel TDX DCAP quote chain must verify offline");

        // Tampered MRTD prefix rejected.
        let mut forged = report.clone();
        let mut bad_quote = quote_bytes.clone();
        bad_quote[TDX_MRTD_OFFSET] ^= 1;
        forged.hardware_quote.as_mut().unwrap().quote_bytes_hex = hex::encode(&bad_quote);
        assert!(verify_tee_attestation(&forged, &worker_pk, &trust).is_err());

        // Negative test: flipping any byte in bytes 32..48 of Intel TDX MRTD fails
        // verify_intel_tdx_dcap_quote even when the quote is validly re-signed.
        let pck_cert = Certificate::from_der(&pck_der).unwrap();
        for idx in 32..48 {
            let mut tampered_mrtd = mrtd;
            tampered_mrtd[idx] ^= 0x01;
            let resigned_quote =
                build_intel_tdx_dcap_quote(&tampered_mrtd, &report_data, &att_key, &pck_key)
                    .unwrap();
            assert!(
                verify_intel_tdx_dcap_quote(&resigned_quote, &pck_cert, &report_data, &mrtd)
                    .is_err(),
                "MRTD suffix byte {idx} modification must fail verify_intel_tdx_dcap_quote"
            );
        }
    }

    #[test]
    fn tampered_pcr_model_or_report_data_rejected() {
        let (mut report, trust) = fixture();
        report.measurement_pcr[0] ^= 1;
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_err());

        let (mut report, trust) = fixture();
        report.model_digest[0] ^= 1;
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_err());

        let (mut report, trust) = fixture();
        report.report_data[0] ^= 1;
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_err());

        let (report, mut trust) = fixture();
        trust.pinned_measurement_pcrs = vec![vec![0xEEu8; 32]];
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_err());
    }
}
