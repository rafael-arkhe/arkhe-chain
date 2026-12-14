//! Confidential Computing TEE remote attestation verification (AMD SEV-SNP / Intel TDX).
//!
//! Pure verifier: performs no filesystem, network, or wall-clock I/O.
//! Delegates hardware quote parsing, full 48-byte SHA-384 measurement checks,
//! and X.509 certificate chain verification against pinned vendor roots to the
//! canonical [`arkhe_tee`] crate. Synthetic Ed25519 attestation fallbacks are
//! unconditionally rejected.

use arkhe_core::Digest32;
pub use arkhe_tee::{
    Digest48, OfflineQuoteVerification, TeeHardwareQuote, TeeMeasurement, TeePlatform,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};

const TEE_REPORT_DATA_DOMAIN: &[u8] = b"AKG:TEE:REPORT-DATA:v1\0";

/// Schema version for full 48-byte SHA-384 hardware TEE attestation reports.
pub const TEE_ATTESTATION_SCHEMA_VERSION: u32 = 2;

const fn default_schema_version() -> u32 {
    TEE_ATTESTATION_SCHEMA_VERSION
}

const fn default_require_hardware_quote() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeAttestationReport {
    /// Wire schema version (v2 = full 48-byte SHA-384 hardware measurements).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub platform: TeePlatform,
    /// Full 48-byte SHA-384 enclave runtime launch measurement (Intel TDX `MRTD`
    /// or AMD SEV-SNP `MEASUREMENT`). Truncated 32-byte values are rejected.
    pub measurement: TeeMeasurement,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeTrustPolicy {
    pub allowed_platforms: Vec<TeePlatform>,
    /// Pinned full 48-byte SHA-384 launch measurements (Intel TDX `MRTD` / AMD SEV-SNP `MEASUREMENT`).
    pub pinned_measurements: Vec<TeeMeasurement>,
    pub pinned_model_digest: [u8; 32],
    pub earliest_issued_at: u64,
    pub latest_issued_at: u64,
    /// Pinned vendor root CA DER certificates (AMD ARK / Intel SGX-TDX Root CA), hex-encoded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_vendor_root_certs_der_hex: Vec<String>,
    /// Hardware quote verification is mandatory and defaults to `true`.
    /// Setting this to `false` fails closed.
    #[serde(default = "default_require_hardware_quote")]
    pub require_hardware_quote: bool,
}

/// Verify a TEE remote attestation report offline against an operator's pinned
/// `TeeTrustPolicy` and expected enclave worker public key.
///
/// Always fails closed unless a valid hardware TEE quote (AMD SEV-SNP ABI v2 or
/// Intel TDX DCAP v4) and vendor X.509 certificate chain verify against
/// `trust.pinned_vendor_root_certs_der_hex` via [`arkhe_tee::verify_offline_hardware_quote`].
pub fn verify_tee_attestation(
    report: &TeeAttestationReport,
    expected_worker_pubkey: &[u8; 32],
    trust: &TeeTrustPolicy,
) -> Result<(), &'static str> {
    if !trust.require_hardware_quote {
        return Err("hardware TEE quote verification cannot be disabled");
    }
    if trust.allowed_platforms.is_empty()
        || trust.pinned_measurements.is_empty()
        || trust.pinned_model_digest == [0u8; 32]
        || trust.earliest_issued_at > trust.latest_issued_at
    {
        return Err("invalid TEE trust policy");
    }
    if trust.pinned_vendor_root_certs_der_hex.is_empty() {
        return Err("hardware TEE policy requires pinned vendor root X.509 certificates");
    }
    if !trust.allowed_platforms.contains(&report.platform) {
        return Err("TEE platform not allowed by trust policy");
    }
    report
        .measurement
        .validate_for_platform(report.platform)
        .map_err(|_| "invalid TEE launch measurement")?;
    if !trust.pinned_measurements.contains(&report.measurement) {
        return Err("TEE measurement not pinned in trust policy");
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

    let hw = report
        .hardware_quote
        .as_ref()
        .ok_or("hardware TEE quote required; simulated Ed25519 JSON report rejected")?;
    let expected_report_data: [u8; 64] = expected_data
        .try_into()
        .map_err(|_| "TEE REPORT_DATA must be 64 bytes")?;

    arkhe_tee::verify_offline_hardware_quote(
        report.platform,
        hw,
        &trust.pinned_vendor_root_certs_der_hex,
        &report.measurement,
        &expected_report_data,
        report.issued_at,
    )
    .map_err(|_| "TEE hardware quote verification failed")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_tee::offline_verifier::{SEV_SNP_REPORT_DATA_OFFSET, TDX_MRTD_OFFSET};
    use arkhe_tee::test_fixtures::{
        build_amd_sev_snp_quote, build_intel_tdx_dcap_quote, build_p256_cert_der,
        build_vendor_cert_chain, shared_vectors,
    };
    use ed25519_dalek::SigningKey;
    use p256::ecdsa::SigningKey as P256SigningKey;

    fn measurement_48(seed: u8) -> TeeMeasurement {
        let mut bytes = [0u8; 48];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        TeeMeasurement::sha384(bytes)
    }

    #[test]
    fn amd_sev_snp_hardware_quote_chain_verifies_and_rejects_forgery() {
        let (root_der, intermediate_der, leaf_der, leaf_key) = build_vendor_cert_chain(
            "AMD ARK Root",
            "AMD ASK Intermediate",
            "AMD VCEK Leaf",
            1_000,
            5_000,
        )
        .unwrap();
        let worker = SigningKey::from_bytes(&[51u8; 32]);
        let worker_pk = worker.verifying_key().to_bytes();
        let measurement = measurement_48(0xAA);
        let model = [0xBBu8; 32];
        let nonce = [0xCCu8; 32];
        let report_data = TeeAttestationReport::expected_report_data(&worker_pk, &model, &nonce);
        let report_data_64: [u8; 64] = report_data.clone().try_into().unwrap();
        let quote_bytes = build_amd_sev_snp_quote(
            measurement.as_digest48().unwrap(),
            &report_data_64,
            &leaf_key,
        )
        .unwrap();

        let report = TeeAttestationReport {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::AmdSevSnp,
            measurement: measurement.clone(),
            model_digest: model,
            worker_public_key: worker_pk,
            report_data,
            nonce,
            issued_at: 2_000,
            tcb_version: "sev-snp-1.55.22".into(),
            hardware_quote: Some(TeeHardwareQuote {
                quote_bytes_hex: hex::encode(&quote_bytes),
                cert_chain_der_hex: vec![hex::encode(&leaf_der), hex::encode(&intermediate_der)],
            }),
        };
        let trust = TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::AmdSevSnp],
            pinned_measurements: vec![measurement.clone()],
            pinned_model_digest: model,
            earliest_issued_at: 1_000,
            latest_issued_at: 3_000,
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&root_der)],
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

        // Tampered last 16 bytes of 48-byte launch measurement rejected (proves no 32-byte truncation).
        let tampered_measurement = shared_vectors::tamper_last_16_bytes(&measurement);
        let mut tampered_report = report.clone();
        tampered_report.measurement = tampered_measurement.clone();
        let mut tampered_trust = trust.clone();
        tampered_trust.pinned_measurements = vec![tampered_measurement];
        assert!(verify_tee_attestation(&tampered_report, &worker_pk, &tampered_trust).is_err());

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

        // Missing hardware quote (synthetic stub) rejected even if caller sets require_hardware_quote = false.
        let mut stub_report = report.clone();
        stub_report.hardware_quote = None;
        assert!(verify_tee_attestation(&stub_report, &worker_pk, &trust).is_err());
        let mut disabled_trust = trust.clone();
        disabled_trust.require_hardware_quote = false;
        assert!(verify_tee_attestation(&stub_report, &worker_pk, &disabled_trust).is_err());
    }

    #[test]
    fn intel_tdx_dcap_hardware_quote_chain_verifies_and_rejects_forgery() {
        let (root_der, intermediate_der, leaf_der, leaf_key) = build_vendor_cert_chain(
            "Intel SGX Root CA",
            "Intel PCK Processor CA",
            "Intel PCK Leaf",
            1_000,
            5_000,
        )
        .unwrap();
        let att_key = P256SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
        let worker = SigningKey::from_bytes(&[52u8; 32]);
        let worker_pk = worker.verifying_key().to_bytes();
        let measurement = measurement_48(0x12);
        let model = [0x34u8; 32];
        let nonce = [0x56u8; 32];
        let report_data = TeeAttestationReport::expected_report_data(&worker_pk, &model, &nonce);
        let report_data_64: [u8; 64] = report_data.clone().try_into().unwrap();
        let quote_bytes = build_intel_tdx_dcap_quote(
            measurement.as_digest48().unwrap(),
            &report_data_64,
            &att_key,
            &leaf_key,
        )
        .unwrap();

        let report = TeeAttestationReport {
            schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
            platform: TeePlatform::IntelTdx,
            measurement: measurement.clone(),
            model_digest: model,
            worker_public_key: worker_pk,
            report_data,
            nonce,
            issued_at: 2_000,
            tcb_version: "tdx-1.5.08".into(),
            hardware_quote: Some(TeeHardwareQuote {
                quote_bytes_hex: hex::encode(&quote_bytes),
                cert_chain_der_hex: vec![hex::encode(&leaf_der), hex::encode(&intermediate_der)],
            }),
        };
        let trust = TeeTrustPolicy {
            allowed_platforms: vec![TeePlatform::IntelTdx],
            pinned_measurements: vec![measurement.clone()],
            pinned_model_digest: model,
            earliest_issued_at: 1_000,
            latest_issued_at: 3_000,
            pinned_vendor_root_certs_der_hex: vec![hex::encode(&root_der)],
            require_hardware_quote: true,
        };

        verify_tee_attestation(&report, &worker_pk, &trust)
            .expect("valid Intel TDX DCAP quote chain must verify offline");

        // Tampered MRTD rejected.
        let mut forged = report.clone();
        let mut bad_quote = quote_bytes;
        bad_quote[TDX_MRTD_OFFSET] ^= 1;
        forged.hardware_quote.as_mut().unwrap().quote_bytes_hex = hex::encode(&bad_quote);
        assert!(verify_tee_attestation(&forged, &worker_pk, &trust).is_err());

        // Tampered last 16 bytes of 48-byte MRTD rejected.
        let tampered_measurement = shared_vectors::tamper_last_16_bytes(&measurement);
        let mut tampered_report = report;
        tampered_report.measurement = tampered_measurement.clone();
        let mut tampered_trust = trust;
        tampered_trust.pinned_measurements = vec![tampered_measurement];
        assert!(verify_tee_attestation(&tampered_report, &worker_pk, &tampered_trust).is_err());
    }

    #[test]
    fn shared_cross_repo_vectors_verify_and_reject_truncation() {
        let worker = SigningKey::from_bytes(&[71u8; 32]);
        let worker_pk = worker.verifying_key().to_bytes();
        let model = [0x44u8; 32];
        let nonce = [0x88u8; 32];
        let report_data_vec =
            TeeAttestationReport::expected_report_data(&worker_pk, &model, &nonce);
        let report_data: [u8; 64] = report_data_vec.clone().try_into().unwrap();

        for vec in [
            shared_vectors::valid_intel_tdx_vector(report_data),
            shared_vectors::valid_amd_sev_snp_vector(report_data),
        ] {
            let report = TeeAttestationReport {
                schema_version: TEE_ATTESTATION_SCHEMA_VERSION,
                platform: vec.platform,
                measurement: vec.measurement.clone(),
                model_digest: model,
                worker_public_key: worker_pk,
                report_data: report_data_vec.clone(),
                nonce,
                issued_at: vec.evaluation_time_unix_secs,
                tcb_version: "canonical-v1".into(),
                hardware_quote: Some(vec.hardware_quote.clone()),
            };
            let trust = TeeTrustPolicy {
                allowed_platforms: vec![vec.platform],
                pinned_measurements: vec![vec.measurement.clone()],
                pinned_model_digest: model,
                earliest_issued_at: vec.evaluation_time_unix_secs - 100,
                latest_issued_at: vec.evaluation_time_unix_secs + 100,
                pinned_vendor_root_certs_der_hex: vec![vec.pinned_root_cert_der_hex.clone()],
                require_hardware_quote: true,
            };
            verify_tee_attestation(&report, &worker_pk, &trust)
                .expect("shared cross-repo vector must verify");

            // Truncated 32-byte measurement hex fails deserialization.
            let truncated_json = format!("\"{}\"", hex::encode(&vec.measurement.as_bytes()[..32]));
            assert!(serde_json::from_str::<TeeMeasurement>(&truncated_json).is_err());
        }
    }
}
