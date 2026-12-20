//! Abstração `RuntimeAttestor` e adaptador `LocalAttestor` para atestação remota TEE (`I-ABIN-31`).
//!
//! **Nota epistêmica:** `LocalAttestor` valida o contrato, o vínculo `model_digest` ↔ `report_data`
//! (SHA-256) e expiração. Em produção, deve ser substituído por adaptador hardware real
//! (AMD SEV-SNP, Intel TDX ou AWS Nitro Enclaves) com validação da cadeia de certificados do fabricante.

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TeeType {
    AmdSevSnp,
    IntelTdx,
    AwsNitro,
    ConfidentialGpu,
    LocalSimulated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationError {
    InvalidDigest,
    DigestMismatch,
    ReportIntegrityMismatch,
    ExpiredReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationReport {
    pub report_data: Vec<u8>,
    pub model_digest: [u8; 32],
    pub report_digest_sha256: [u8; 32],
    pub timestamp: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub tee_type: TeeType,
}

impl AttestationReport {
    pub fn digest_hex(&self) -> String {
        format!("sha256:{}", hex::encode(self.report_digest_sha256))
    }
}

pub trait RuntimeAttestor: Send + Sync {
    fn attest(&self, model_digest: &[u8; 32]) -> Result<AttestationReport, AttestationError>;
    fn verify(
        &self,
        report: &AttestationReport,
        expected_model_digest: &[u8; 32],
        now: DateTime<Utc>,
    ) -> Result<(), AttestationError>;
}

/// Adaptador local determinístico para testes e benchmarks (não é prova de hardware real).
#[derive(Debug, Clone)]
pub struct LocalAttestor {
    pub tee_type: TeeType,
    pub ttl_seconds: i64,
}

impl LocalAttestor {
    pub fn new(tee_type: TeeType) -> Self {
        Self {
            tee_type,
            ttl_seconds: 300,
        }
    }

    fn compute_report_digest(model_digest: &[u8; 32], report_data: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"SADI-ABIN-TEE-REPORT-V5");
        hasher.update(model_digest);
        hasher.update(report_data);
        hasher.finalize().into()
    }
}

impl RuntimeAttestor for LocalAttestor {
    fn attest(&self, model_digest: &[u8; 32]) -> Result<AttestationReport, AttestationError> {
        let mut report_data = Vec::with_capacity(64);
        report_data.extend_from_slice(b"SIMULATED-TEE-MEASUREMENT-v5::::");
        report_data.extend_from_slice(model_digest);
        let report_digest_sha256 = Self::compute_report_digest(model_digest, &report_data);
        let timestamp = Utc::now();
        let expires_at = timestamp + chrono::Duration::seconds(self.ttl_seconds);

        Ok(AttestationReport {
            report_data,
            model_digest: *model_digest,
            report_digest_sha256,
            timestamp,
            expires_at,
            tee_type: self.tee_type,
        })
    }

    fn verify(
        &self,
        report: &AttestationReport,
        expected_model_digest: &[u8; 32],
        now: DateTime<Utc>,
    ) -> Result<(), AttestationError> {
        if report.model_digest != *expected_model_digest {
            return Err(AttestationError::DigestMismatch);
        }
        if now > report.expires_at {
            return Err(AttestationError::ExpiredReport);
        }
        let recomputed = Self::compute_report_digest(&report.model_digest, &report.report_data);
        if report.report_digest_sha256 != recomputed {
            return Err(AttestationError::ReportIntegrityMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_local_attestor_round_trip() {
        let attestor = LocalAttestor::new(TeeType::AwsNitro);
        let model_digest = [1u8; 32];
        let report = attestor.attest(&model_digest).unwrap();
        attestor.verify(&report, &model_digest, Utc::now()).unwrap();
    }

    #[test]
    fn test_wrong_model_digest_rejected() {
        let attestor = LocalAttestor::new(TeeType::AmdSevSnp);
        let report = attestor.attest(&[1u8; 32]).unwrap();
        assert_eq!(
            attestor.verify(&report, &[2u8; 32], Utc::now()),
            Err(AttestationError::DigestMismatch)
        );
    }

    #[test]
    fn test_tampered_report_rejected() {
        let attestor = LocalAttestor::new(TeeType::IntelTdx);
        let model_digest = [7u8; 32];
        let mut report = attestor.attest(&model_digest).unwrap();
        report.report_data[0] ^= 0x01;
        assert_eq!(
            attestor.verify(&report, &model_digest, Utc::now()),
            Err(AttestationError::ReportIntegrityMismatch)
        );
    }
}
