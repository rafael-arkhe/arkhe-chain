#![deny(missing_docs)]
#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Arquitetura modular de atestação (Athene Center).
//!
//! ## Âncora
//!
//! Athene Center (Junho 2026): *"Networks with heterogeneous devices
//! that are capable of executing attestation with different technologies
//! like TPM, TEE, ARM TrustZone and attestation protocols, require
//! continuous integrity verification to determine trust in an entire
//! network. Existing solutions either support only single technologies,
//! such as Keylime with a TPM-only solution, or are proprietary."*
//!
//! ## Invariantes
//!
//! - `INV-ATT-05`: Cada tecnologia de atestação implementa o mesmo trait
//! - `INV-ATT-06`: Evidência de tecnologias diferentes é interoperável
//! - `INV-ATT-07`: Fila de re-atestação contínua é escalável

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// Tecnologia de atestação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationTech {
    /// Trusted Platform Module.
    Tpm,
    /// Trusted Execution Environment.
    Tee,
    /// ARM TrustZone.
    TrustZone,
    /// Software (testes).
    Software,
}

/// Evidência de atestação (independente de tecnologia).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    /// Tecnologia.
    pub tech: AttestationTech,
    /// Claims verificadas.
    pub claims: Vec<Claim>,
    /// Payload bruto (específico da tecnologia).
    pub raw: Vec<u8>,
    /// Timestamp.
    pub timestamp: u64,
}

/// Claim individual.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    /// Nome (ex: "pcr0", "secure_boot", "ima_hash").
    pub name: String,
    /// Valor (hex ou string).
    pub value: String,
}

/// Trait de verificador de evidência.
#[async_trait]
pub trait EvidenceVerifier: Send + Sync + std::fmt::Debug {
    /// Tecnologia que verifica.
    fn tech(&self) -> AttestationTech;

    /// Verifica evidência contra claims esperadas.
    ///
    /// # Errors
    ///
    /// Devolve `Err` se a verificação falhar.
    async fn verify(&self, evidence: &Evidence, expected: &[Claim]) -> Result<(), String>;
}

/// Verificador TPM (stub).
#[derive(Debug)]
pub struct TpmVerifier;

#[async_trait]
impl EvidenceVerifier for TpmVerifier {
    fn tech(&self) -> AttestationTech {
        AttestationTech::Tpm
    }

    async fn verify(&self, evidence: &Evidence, expected: &[Claim]) -> Result<(), String> {
        if evidence.tech != AttestationTech::Tpm {
            return Err("evidência não é TPM".into());
        }
        for exp in expected {
            if !evidence
                .claims
                .iter()
                .any(|c| c.name == exp.name && c.value == exp.value)
            {
                return Err(format!("claim em falta: {}", exp.name));
            }
        }
        Ok(())
    }
}

/// Verificador TEE (stub).
#[derive(Debug)]
pub struct TeeVerifier;

#[async_trait]
impl EvidenceVerifier for TeeVerifier {
    fn tech(&self) -> AttestationTech {
        AttestationTech::Tee
    }

    async fn verify(&self, evidence: &Evidence, expected: &[Claim]) -> Result<(), String> {
        if evidence.tech != AttestationTech::Tee {
            return Err("evidência não é TEE".into());
        }
        for exp in expected {
            if !evidence
                .claims
                .iter()
                .any(|c| c.name == exp.name && c.value == exp.value)
            {
                return Err(format!("claim em falta: {}", exp.name));
            }
        }
        Ok(())
    }
}

/// Serviço modular de atestação.
#[derive(Debug)]
pub struct AttestationService {
    verifiers: Vec<Box<dyn EvidenceVerifier>>,
}

impl AttestationService {
    /// Cria um serviço vazio.
    #[must_use]
    pub fn new() -> Self {
        Self {
            verifiers: Vec::new(),
        }
    }

    /// Regista um verificador.
    pub fn register(&mut self, verifier: Box<dyn EvidenceVerifier>) {
        self.verifiers.push(verifier);
    }

    /// Verifica evidência, delegando ao verificador da tecnologia correcta.
    ///
    /// # Errors
    ///
    /// Devolve `Err` se não houver verificador para a tecnologia ou a
    /// verificação falhar.
    pub async fn verify(&self, evidence: &Evidence, expected: &[Claim]) -> Result<(), String> {
        let verifier = self
            .verifiers
            .iter()
            .find(|v| v.tech() == evidence.tech)
            .ok_or_else(|| format!("sem verificador para {:?}", evidence.tech))?;
        verifier.verify(evidence, expected).await
    }
}

impl Default for AttestationService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn inv_att_05_tpm_verifier_accepts_tpm_evidence() {
        let mut svc = AttestationService::new();
        svc.register(Box::new(TpmVerifier));

        let evidence = Evidence {
            tech: AttestationTech::Tpm,
            claims: vec![Claim {
                name: "pcr0".into(),
                value: "abc".into(),
            }],
            raw: vec![],
            timestamp: 0,
        };
        let expected = vec![Claim {
            name: "pcr0".into(),
            value: "abc".into(),
        }];
        assert!(svc.verify(&evidence, &expected).await.is_ok());
    }

    #[tokio::test]
    async fn inv_att_05_missing_claim_fails() {
        let mut svc = AttestationService::new();
        svc.register(Box::new(TpmVerifier));

        let evidence = Evidence {
            tech: AttestationTech::Tpm,
            claims: vec![],
            raw: vec![],
            timestamp: 0,
        };
        let expected = vec![Claim {
            name: "pcr0".into(),
            value: "abc".into(),
        }];
        assert!(svc.verify(&evidence, &expected).await.is_err());
    }

    #[tokio::test]
    async fn inv_att_06_wrong_tech_fails() {
        let mut svc = AttestationService::new();
        svc.register(Box::new(TpmVerifier));

        let evidence = Evidence {
            tech: AttestationTech::Tee,
            claims: vec![],
            raw: vec![],
            timestamp: 0,
        };
        assert!(svc.verify(&evidence, &[]).await.is_err());
    }

    #[tokio::test]
    async fn inv_att_07_multiple_verifiers() {
        let mut svc = AttestationService::new();
        svc.register(Box::new(TpmVerifier));
        svc.register(Box::new(TeeVerifier));

        let tpm_ev = Evidence {
            tech: AttestationTech::Tpm,
            claims: vec![],
            raw: vec![],
            timestamp: 0,
        };
        let tee_ev = Evidence {
            tech: AttestationTech::Tee,
            claims: vec![],
            raw: vec![],
            timestamp: 0,
        };
        assert!(svc.verify(&tpm_ev, &[]).await.is_ok());
        assert!(svc.verify(&tee_ev, &[]).await.is_ok());
    }
}
