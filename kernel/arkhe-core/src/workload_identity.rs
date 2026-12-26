//! Identidade criptográfica canônica de workload (`WorkloadIdentity`).
//!
//! Define o contrato único de identidade de workload compartilhado entre
//! `arkhe-attestation-daemon`, `arkhe-wormgraph` (`AKG-MMR-v2`) e
//! `arkhe-provenance-mcp`.
//!
//! **Separação estrita entre atestação e telemetria:** logs, métricas operacionais
//! e auto-relatos de runtime não são representáveis neste tipo. Toda identidade
//! válida exige vínculo criptográfico não-zero com o binário executado e com uma
//! evidência de atestação (`TEE`, `ZKML` ou recibo `AFiR ML-DSA-65`).

use crate::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Prefixo canônico de separação de domínio para serialização determinística de [`WorkloadIdentity`].
pub const WORKLOAD_IDENTITY_DOMAIN_V1: &[u8] = b"AKG:WORKLOAD-IDENTITY:v1\0";

/// Prefixo canônico de separação de domínio para o digest de compromisso de [`WorkloadIdentity`].
pub const WORKLOAD_IDENTITY_COMMIT_DOMAIN_V1: &[u8] = b"AKG:WORKLOAD-IDENTITY:COMMIT:v1\0";

/// Prefixo canônico de separação de domínio para serialização determinística de [`SessionIdentityBinding`].
pub const SESSION_IDENTITY_BINDING_DOMAIN_V1: &[u8] = b"AKG:SESSION-IDENTITY-BINDING:v1\0";

/// Prefixo canônico de separação de domínio para o digest de compromisso de [`SessionIdentityBinding`].
pub const SESSION_IDENTITY_BINDING_COMMIT_DOMAIN_V1: &[u8] =
    b"AKG:SESSION-IDENTITY-BINDING:COMMIT:v1\0";

/// Mecanismo criptográfico de atestação aceito para vincular um workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadAttestationKind {
    /// Atestação de ambiente de execução confiável em hardware (ex.: SGX/TDX, SEV-SNP, Nitro).
    Tee,
    /// Prova criptográfica verificável de inferência (ZKML).
    Zkml,
    /// Recibo AFiR assinado com `ML-DSA-65` (FIPS 204).
    AfirMlDsa65,
}

impl WorkloadAttestationKind {
    /// Tag binária estável usada na serialização canônica.
    pub const fn domain_tag(self) -> u8 {
        match self {
            Self::Tee => 1,
            Self::Zkml => 2,
            Self::AfirMlDsa65 => 3,
        }
    }

    /// Representação textual canônica em `snake_case`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tee => "tee",
            Self::Zkml => "zkml",
            Self::AfirMlDsa65 => "afir_ml_dsa65",
        }
    }
}

/// Erros determinísticos fail-closed na validação de [`WorkloadIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WorkloadIdentityError {
    #[error("FAIL_CLOSED: workload_id ausente ou vazio")]
    EmptyWorkloadId,
    #[error("FAIL_CLOSED: workload_id malformado (espaços nas bordas ou caracteres de controle)")]
    MalformedWorkloadId,
    #[error("FAIL_CLOSED: binary_digest do workload não pode ser zero")]
    ZeroBinaryDigest,
    #[error("FAIL_CLOSED: model_digest do workload não pode ser zero quando informado")]
    ZeroModelDigest,
    #[error("FAIL_CLOSED: attestation_quote_digest do workload não pode ser zero")]
    ZeroAttestationQuoteDigest,
    #[error("FAIL_CLOSED: agent_id ausente ou vazio")]
    EmptyAgentId,
    #[error("FAIL_CLOSED: agent_id malformado (espaços nas bordas ou caracteres de controle)")]
    MalformedAgentId,
    #[error("FAIL_CLOSED: run_id ausente ou vazio")]
    EmptyRunId,
    #[error("FAIL_CLOSED: run_id malformado (espaços nas bordas ou caracteres de controle)")]
    MalformedRunId,
    #[error("FAIL_CLOSED: model_version ausente ou vazio")]
    EmptyModelVersion,
    #[error(
        "FAIL_CLOSED: model_version malformado (espaços nas bordas ou caracteres de controle)"
    )]
    MalformedModelVersion,
    #[error("FAIL_CLOSED: workload_commit_digest não pode ser zero")]
    ZeroWorkloadCommitDigest,
    #[error("FAIL_CLOSED: workload_commit_digest diverge do compromisso de WorkloadIdentity")]
    WorkloadCommitMismatch { expected: Digest32, found: Digest32 },
    #[error("FAIL_CLOSED: vínculo SessionIdentityBinding ausente ou duplicado no WorkIntent")]
    MissingSessionIdentityBinding,
    #[error("FAIL_CLOSED: digest de SessionIdentityBinding diverge do vínculo esperado")]
    SessionIdentityMismatch { expected: Digest32, found: Digest32 },
}

/// Identidade criptográfica canônica de um workload em execução.
///
/// Vincula de forma imutável o identificador do workload (`workload_id`), o digest
/// de 32 bytes do binário/artefato executado (`binary_digest`), o digest opcional do
/// modelo (`model_digest`), o mecanismo criptográfico de atestação (`attestation_kind`)
/// e o digest da evidência de atestação (`attestation_quote_digest`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIdentity {
    /// Identificador canônico não-vazio do workload (ex.: SPIFFE ID ou URN de workload).
    pub workload_id: String,
    /// Digest de 32 bytes do binário ou imagem executável do workload (obrigatório, não-zero).
    pub binary_digest: Digest32,
    /// Digest opcional de 32 bytes do modelo/pesos vinculados ao workload (quando presente, não-zero).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_digest: Option<Digest32>,
    /// Mecanismo criptográfico de atestação (TEE, ZKML ou AFiR ML-DSA-65).
    pub attestation_kind: WorkloadAttestationKind,
    /// Digest de 32 bytes do quote/prova de atestação criptográfica (obrigatório, não-zero).
    pub attestation_quote_digest: Digest32,
}

impl WorkloadIdentity {
    /// Constrói e valida em modo fail-closed uma [`WorkloadIdentity`] canônica.
    pub fn new(
        workload_id: impl Into<String>,
        binary_digest: Digest32,
        model_digest: Option<Digest32>,
        attestation_kind: WorkloadAttestationKind,
        attestation_quote_digest: Digest32,
    ) -> Result<Self, WorkloadIdentityError> {
        let identity = Self {
            workload_id: workload_id.into(),
            binary_digest,
            model_digest,
            attestation_kind,
            attestation_quote_digest,
        };
        identity.validate()?;
        Ok(identity)
    }

    /// Valida todos os invariantes fail-closed da identidade de workload.
    pub fn validate(&self) -> Result<(), WorkloadIdentityError> {
        let trimmed = self.workload_id.trim();
        if trimmed.is_empty() {
            return Err(WorkloadIdentityError::EmptyWorkloadId);
        }
        if trimmed.len() != self.workload_id.len() || self.workload_id.chars().any(char::is_control)
        {
            return Err(WorkloadIdentityError::MalformedWorkloadId);
        }
        if self.binary_digest == Digest32::ZERO {
            return Err(WorkloadIdentityError::ZeroBinaryDigest);
        }
        if self.model_digest == Some(Digest32::ZERO) {
            return Err(WorkloadIdentityError::ZeroModelDigest);
        }
        if self.attestation_quote_digest == Digest32::ZERO {
            return Err(WorkloadIdentityError::ZeroAttestationQuoteDigest);
        }
        Ok(())
    }

    /// Serialização canônica determinística com separação de domínio e prefixos de comprimento.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let model_len = if self.model_digest.is_some() { 33 } else { 1 };
        let mut out = Vec::with_capacity(
            WORKLOAD_IDENTITY_DOMAIN_V1.len()
                + 8
                + self.workload_id.len()
                + 32
                + model_len
                + 1
                + 32,
        );
        out.extend_from_slice(WORKLOAD_IDENTITY_DOMAIN_V1);
        out.extend_from_slice(&(self.workload_id.len() as u64).to_le_bytes());
        out.extend_from_slice(self.workload_id.as_bytes());
        out.extend_from_slice(&self.binary_digest.0);
        match self.model_digest {
            Some(digest) => {
                out.push(1);
                out.extend_from_slice(&digest.0);
            }
            None => out.push(0),
        }
        out.push(self.attestation_kind.domain_tag());
        out.extend_from_slice(&self.attestation_quote_digest.0);
        out
    }

    /// Digest BLAKE3 canônico de compromisso que resume todos os campos de [`WorkloadIdentity`].
    pub fn commitment_digest(&self) -> Digest32 {
        Digest32::blake3(WORKLOAD_IDENTITY_COMMIT_DOMAIN_V1, &self.canonical_bytes())
    }
}

/// Vínculo imutável do ciclo de vida de identidade de sessão (`agent_id` + `run_id` +
/// `model_version` + `workload_commit_digest`), propagado entre Camada 0 Rust (`WorkIntent`)
/// e `OperationalEnvelope` Python para impedir perda de identidade ou reabilitação silenciosa.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionIdentityBinding {
    /// Identificador canônico não-vazio do agente em execução.
    pub agent_id: String,
    /// Identificador canônico não-vazio da execução/sessão atual.
    pub run_id: String,
    /// Versão imutável do modelo vinculado à sessão.
    pub model_version: String,
    /// Digest BLAKE3 de compromisso derivado de [`WorkloadIdentity::commitment_digest`].
    pub workload_commit_digest: Digest32,
}

fn validate_non_empty_token(
    value: &str,
    empty_err: WorkloadIdentityError,
    malformed_err: WorkloadIdentityError,
) -> Result<(), WorkloadIdentityError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(empty_err);
    }
    if trimmed.len() != value.len() || value.chars().any(char::is_control) {
        return Err(malformed_err);
    }
    Ok(())
}

impl SessionIdentityBinding {
    /// Constrói e valida em modo fail-closed um [`SessionIdentityBinding`] vinculado a [`WorkloadIdentity`].
    pub fn from_workload(
        agent_id: impl Into<String>,
        run_id: impl Into<String>,
        model_version: impl Into<String>,
        workload: &WorkloadIdentity,
    ) -> Result<Self, WorkloadIdentityError> {
        workload.validate()?;
        let binding = Self {
            agent_id: agent_id.into(),
            run_id: run_id.into(),
            model_version: model_version.into(),
            workload_commit_digest: workload.commitment_digest(),
        };
        binding.validate()?;
        Ok(binding)
    }

    /// Valida todos os invariantes fail-closed do vínculo de identidade de sessão.
    pub fn validate(&self) -> Result<(), WorkloadIdentityError> {
        validate_non_empty_token(
            &self.agent_id,
            WorkloadIdentityError::EmptyAgentId,
            WorkloadIdentityError::MalformedAgentId,
        )?;
        validate_non_empty_token(
            &self.run_id,
            WorkloadIdentityError::EmptyRunId,
            WorkloadIdentityError::MalformedRunId,
        )?;
        validate_non_empty_token(
            &self.model_version,
            WorkloadIdentityError::EmptyModelVersion,
            WorkloadIdentityError::MalformedModelVersion,
        )?;
        if self.workload_commit_digest == Digest32::ZERO {
            return Err(WorkloadIdentityError::ZeroWorkloadCommitDigest);
        }
        Ok(())
    }

    /// Verifica em modo fail-closed se este vínculo corresponde exatamente a [`WorkloadIdentity`].
    pub fn verify_against_workload(
        &self,
        workload: &WorkloadIdentity,
    ) -> Result<(), WorkloadIdentityError> {
        workload.validate()?;
        self.validate()?;
        let expected = workload.commitment_digest();
        if self.workload_commit_digest != expected {
            return Err(WorkloadIdentityError::WorkloadCommitMismatch {
                expected,
                found: self.workload_commit_digest,
            });
        }
        Ok(())
    }

    /// Serialização canônica determinística com separação de domínio e prefixos de comprimento.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SESSION_IDENTITY_BINDING_DOMAIN_V1.len()
                + 8
                + self.agent_id.len()
                + 8
                + self.run_id.len()
                + 8
                + self.model_version.len()
                + 32,
        );
        out.extend_from_slice(SESSION_IDENTITY_BINDING_DOMAIN_V1);
        out.extend_from_slice(&(self.agent_id.len() as u64).to_le_bytes());
        out.extend_from_slice(self.agent_id.as_bytes());
        out.extend_from_slice(&(self.run_id.len() as u64).to_le_bytes());
        out.extend_from_slice(self.run_id.as_bytes());
        out.extend_from_slice(&(self.model_version.len() as u64).to_le_bytes());
        out.extend_from_slice(self.model_version.as_bytes());
        out.extend_from_slice(&self.workload_commit_digest.0);
        out
    }

    /// Digest BLAKE3 canônico de compromisso deste vínculo de identidade de sessão.
    pub fn binding_digest(&self) -> Digest32 {
        Digest32::blake3(
            SESSION_IDENTITY_BINDING_COMMIT_DOMAIN_V1,
            &self.canonical_bytes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_identity() -> WorkloadIdentity {
        WorkloadIdentity::new(
            "spiffe://arkhe.local/ns/prod/sa/inference-worker",
            Digest32::blake3(b"TEST:BIN", b"worker-v1"),
            Some(Digest32::blake3(b"TEST:MODEL", b"model-v1")),
            WorkloadAttestationKind::Tee,
            Digest32::blake3(b"TEST:QUOTE", b"sgx-quote-v1"),
        )
        .expect("identidade válida")
    }

    #[test]
    fn valid_workload_identity_produces_deterministic_commitment() {
        let a = sample_identity();
        let b = sample_identity();
        assert_eq!(a.canonical_bytes(), b.canonical_bytes());
        assert_eq!(a.commitment_digest(), b.commitment_digest());
        assert_ne!(a.commitment_digest(), Digest32::ZERO);

        let json = serde_json::to_string(&a).expect("serializar JSON");
        let parsed: WorkloadIdentity = serde_json::from_str(&json).expect("desserializar JSON");
        assert_eq!(parsed, a);
    }

    #[test]
    fn commitment_changes_when_any_field_changes() {
        let base = sample_identity();
        let base_digest = base.commitment_digest();

        let mut changed_id = base.clone();
        changed_id.workload_id = "spiffe://arkhe.local/ns/prod/sa/other".into();
        assert_ne!(changed_id.commitment_digest(), base_digest);

        let mut changed_bin = base.clone();
        changed_bin.binary_digest = Digest32::blake3(b"TEST:BIN", b"worker-v2");
        assert_ne!(changed_bin.commitment_digest(), base_digest);

        let mut changed_model = base.clone();
        changed_model.model_digest = None;
        assert_ne!(changed_model.commitment_digest(), base_digest);

        let mut changed_kind = base.clone();
        changed_kind.attestation_kind = WorkloadAttestationKind::Zkml;
        assert_ne!(changed_kind.commitment_digest(), base_digest);

        let mut changed_quote = base.clone();
        changed_quote.attestation_quote_digest = Digest32::blake3(b"TEST:QUOTE", b"sgx-quote-v2");
        assert_ne!(changed_quote.commitment_digest(), base_digest);
    }

    #[test]
    fn validate_rejects_empty_malformed_or_zero_fields_fail_closed() {
        let base = sample_identity();

        assert_eq!(
            WorkloadIdentity::new(
                "   ",
                base.binary_digest,
                base.model_digest,
                base.attestation_kind,
                base.attestation_quote_digest,
            ),
            Err(WorkloadIdentityError::EmptyWorkloadId)
        );

        assert_eq!(
            WorkloadIdentity::new(
                " spiffe://arkhe.local/worker ",
                base.binary_digest,
                base.model_digest,
                base.attestation_kind,
                base.attestation_quote_digest,
            ),
            Err(WorkloadIdentityError::MalformedWorkloadId)
        );

        assert_eq!(
            WorkloadIdentity::new(
                "spiffe://arkhe.local/worker\n",
                base.binary_digest,
                base.model_digest,
                base.attestation_kind,
                base.attestation_quote_digest,
            ),
            Err(WorkloadIdentityError::MalformedWorkloadId)
        );

        assert_eq!(
            WorkloadIdentity::new(
                base.workload_id.clone(),
                Digest32::ZERO,
                base.model_digest,
                base.attestation_kind,
                base.attestation_quote_digest,
            ),
            Err(WorkloadIdentityError::ZeroBinaryDigest)
        );

        assert_eq!(
            WorkloadIdentity::new(
                base.workload_id.clone(),
                base.binary_digest,
                Some(Digest32::ZERO),
                base.attestation_kind,
                base.attestation_quote_digest,
            ),
            Err(WorkloadIdentityError::ZeroModelDigest)
        );

        assert_eq!(
            WorkloadIdentity::new(
                base.workload_id.clone(),
                base.binary_digest,
                base.model_digest,
                base.attestation_kind,
                Digest32::ZERO,
            ),
            Err(WorkloadIdentityError::ZeroAttestationQuoteDigest)
        );
    }

    #[test]
    fn serde_rejects_unknown_fields_and_telemetry_kinds() {
        let base = sample_identity();
        let mut value = serde_json::to_value(&base).expect("to_value");
        value
            .as_object_mut()
            .expect("object")
            .insert("telemetry_snapshot".into(), serde_json::json!("fake"));
        assert!(serde_json::from_value::<WorkloadIdentity>(value).is_err());

        let mut bad_kind = serde_json::to_value(&base).expect("to_value");
        bad_kind["attestation_kind"] = serde_json::json!("prometheus_telemetry");
        assert!(serde_json::from_value::<WorkloadIdentity>(bad_kind).is_err());
    }
}
