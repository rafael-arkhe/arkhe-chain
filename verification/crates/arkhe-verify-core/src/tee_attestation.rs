//! Confidential Computing TEE remote attestation verification (AMD SEV-SNP / Intel TDX).
//!
//! Pure verifier: performs no filesystem, network, or wall-clock I/O.
//! Binds an enclave-held ephemeral Ed25519 worker public key and pinned GGUF
//! model digest into the hardware report data and verifies the platform
//! measurement PCR and hardware endorsement signature.

use arkhe_core::{canonical::encode_value, Digest32};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;

const TEE_REPORT_DATA_DOMAIN: &[u8] = b"AKG:TEE:REPORT-DATA:v1\0";
const TEE_ATTESTATION_DOMAIN: &[u8] = b"AKG:TEE:ATTESTATION:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TeePlatform {
    AmdSevSnp,
    IntelTdx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeAttestationReport {
    pub platform: TeePlatform,
    /// Enclave runtime launch measurement / PCR digest.
    pub measurement_pcr: [u8; 32],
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
    /// Platform hardware endorsement verifying key (VCEK/PCK).
    pub endorsement_public_key: [u8; 32],
    pub quote_signature_hex: String,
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
            "measurement_pcr": hex::encode(self.measurement_pcr),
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
    pub pinned_measurement_pcrs: Vec<[u8; 32]>,
    pub pinned_model_digest: [u8; 32],
    pub endorsement_public_keys: Vec<[u8; 32]>,
    pub earliest_issued_at: u64,
    pub latest_issued_at: u64,
}

/// Generate a signed TEE attestation report binding an enclave-held Ed25519
/// worker public key and pinned GGUF model digest.
#[allow(clippy::too_many_arguments)]
pub fn generate_tee_attestation(
    platform: TeePlatform,
    measurement_pcr: [u8; 32],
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
        measurement_pcr,
        model_digest,
        worker_public_key,
        report_data,
        nonce,
        issued_at,
        tcb_version,
        endorsement_public_key: endorsement_key.verifying_key().to_bytes(),
        quote_signature_hex: String::new(),
    };
    let sig = endorsement_key.sign(&report.signing_bytes());
    report.quote_signature_hex = hex::encode(sig.to_bytes());
    report
}

/// Verify a TEE remote attestation report offline against an operator's pinned
/// `TeeTrustPolicy` and expected enclave worker public key.
pub fn verify_tee_attestation(
    report: &TeeAttestationReport,
    expected_worker_pubkey: &[u8; 32],
    trust: &TeeTrustPolicy,
) -> Result<(), &'static str> {
    if trust.allowed_platforms.is_empty()
        || trust.pinned_measurement_pcrs.is_empty()
        || trust.pinned_model_digest == [0u8; 32]
        || trust.endorsement_public_keys.is_empty()
        || trust.earliest_issued_at > trust.latest_issued_at
    {
        return Err("invalid TEE trust policy");
    }
    if !trust.allowed_platforms.contains(&report.platform) {
        return Err("TEE platform not allowed by trust policy");
    }
    if report.measurement_pcr == [0u8; 32]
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
    let raw =
        hex::decode(&report.quote_signature_hex).map_err(|_| "invalid TEE quote signature hex")?;
    let sig = Signature::from_slice(&raw).map_err(|_| "invalid TEE quote signature length")?;
    endorsement_vk
        .verify_strict(&report.signing_bytes(), &sig)
        .map_err(|_| "TEE quote signature rejected")
}

#[cfg(test)]
mod tests {
    use super::*;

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
            pinned_measurement_pcrs: vec![pcr],
            pinned_model_digest: model,
            endorsement_public_keys: vec![endorsement.verifying_key().to_bytes()],
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
        };
        (report, trust)
    }

    #[test]
    fn valid_tee_attestation_verifies_offline() {
        let (report, trust) = fixture();
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_ok());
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
        trust.pinned_measurement_pcrs = vec![[0xEEu8; 32]];
        assert!(verify_tee_attestation(&report, &report.worker_public_key, &trust).is_err());
    }
}
