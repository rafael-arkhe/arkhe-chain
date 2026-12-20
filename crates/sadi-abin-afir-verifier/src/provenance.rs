//! Proveniência de build **SLSA / in-toto** (`I-ABIN-10`, `I-ABIN-31`) e wrapper `AfirWithAttestation`.

use crate::attestation::{AttestationError, AttestationReport, RuntimeAttestor};
use crate::Afir;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProvenanceError {
    MissingArtifactName,
    DigestMismatch,
    EmptyBuildSteps,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactSubject {
    pub name: String,
    pub sha256_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStep {
    pub name: String,
    pub command_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Material {
    pub uri: String,
    pub sha256_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvenanceStatement {
    pub subject: ArtifactSubject,
    pub build_type: String,
    pub builder_id: String,
    pub steps: Vec<BuildStep>,
    pub materials: Vec<Material>,
    pub link_digest_sha256: [u8; 32],
}

impl ProvenanceStatement {
    pub fn link_ref(&self) -> String {
        format!("in-toto://sha256:{}", hex::encode(self.link_digest_sha256))
    }
}

pub trait BuildProvenance: Send + Sync {
    fn generate_provenance(
        &self,
        artifact_name: &str,
        artifact_digest: &[u8; 32],
        steps: &[BuildStep],
        materials: &[Material],
    ) -> Result<ProvenanceStatement, ProvenanceError>;

    fn verify_provenance(
        &self,
        statement: &ProvenanceStatement,
        expected_digest: &[u8; 32],
    ) -> Result<(), ProvenanceError>;
}

#[derive(Debug, Clone)]
pub struct LocalProvenanceVerifier {
    pub builder_id: String,
}

impl Default for LocalProvenanceVerifier {
    fn default() -> Self {
        Self {
            builder_id: "https://arkhe.local/builders/sadi-abin-v5".into(),
        }
    }
}

impl LocalProvenanceVerifier {
    fn compute_link_digest(
        subject: &ArtifactSubject,
        builder_id: &str,
        steps: &[BuildStep],
        materials: &[Material],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"SADI-ABIN-IN-TOTO-V5");
        h.update(subject.name.as_bytes());
        h.update(subject.sha256_digest);
        h.update(builder_id.as_bytes());
        for s in steps {
            h.update(s.name.as_bytes());
            h.update(s.command_sha256);
        }
        for m in materials {
            h.update(m.uri.as_bytes());
            h.update(m.sha256_digest);
        }
        h.finalize().into()
    }
}

impl BuildProvenance for LocalProvenanceVerifier {
    fn generate_provenance(
        &self,
        artifact_name: &str,
        artifact_digest: &[u8; 32],
        steps: &[BuildStep],
        materials: &[Material],
    ) -> Result<ProvenanceStatement, ProvenanceError> {
        if artifact_name.trim().is_empty() {
            return Err(ProvenanceError::MissingArtifactName);
        }
        if steps.is_empty() {
            return Err(ProvenanceError::EmptyBuildSteps);
        }
        let subject = ArtifactSubject {
            name: artifact_name.to_string(),
            sha256_digest: *artifact_digest,
        };
        let link_digest_sha256 =
            Self::compute_link_digest(&subject, &self.builder_id, steps, materials);

        Ok(ProvenanceStatement {
            subject,
            build_type: "https://slsa.dev/provenance/v1".into(),
            builder_id: self.builder_id.clone(),
            steps: steps.to_vec(),
            materials: materials.to_vec(),
            link_digest_sha256,
        })
    }

    fn verify_provenance(
        &self,
        statement: &ProvenanceStatement,
        expected_digest: &[u8; 32],
    ) -> Result<(), ProvenanceError> {
        if statement.subject.sha256_digest != *expected_digest {
            return Err(ProvenanceError::DigestMismatch);
        }
        let recomputed = Self::compute_link_digest(
            &statement.subject,
            &statement.builder_id,
            &statement.steps,
            &statement.materials,
        );
        if statement.link_digest_sha256 != recomputed {
            return Err(ProvenanceError::DigestMismatch);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AfirWithAttestation {
    pub afir: Afir,
    pub attestation_report: AttestationReport,
    pub build_provenance: ProvenanceStatement,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestationBindError {
    Attestation(AttestationError),
    Provenance(ProvenanceError),
}

impl AfirWithAttestation {
    pub fn bind(
        mut afir: Afir,
        model_digest: &[u8; 32],
        artifact_name: &str,
        steps: &[BuildStep],
        materials: &[Material],
        attestor: &dyn RuntimeAttestor,
        provenance: &dyn BuildProvenance,
    ) -> Result<Self, AttestationBindError> {
        let attestation_report = attestor
            .attest(model_digest)
            .map_err(AttestationBindError::Attestation)?;
        let build_provenance = provenance
            .generate_provenance(artifact_name, model_digest, steps, materials)
            .map_err(AttestationBindError::Provenance)?;

        afir.model_digest = Some(format!("sha256:{}", hex::encode(model_digest)));
        afir.runtime_attestation_digest = Some(attestation_report.digest_hex());
        afir.build_provenance_ref = Some(build_provenance.link_ref());

        Ok(Self {
            afir,
            attestation_report,
            build_provenance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{LocalAttestor, TeeType};
    use crate::tests::sample_inference_afir;

    #[test]
    fn test_provenance_and_afir_binding_round_trip() {
        let attestor = LocalAttestor::new(TeeType::AwsNitro);
        let prov = LocalProvenanceVerifier::default();
        let model_digest = [0xAAu8; 32];
        let steps = vec![BuildStep {
            name: "build-model-container".into(),
            command_sha256: [0x11u8; 32],
        }];
        let materials = vec![Material {
            uri: "git+https://arkhe.local/model@main".into(),
            sha256_digest: [0x22u8; 32],
        }];

        let bound = AfirWithAttestation::bind(
            sample_inference_afir(),
            &model_digest,
            "sadi-model.gguf",
            &steps,
            &materials,
            &attestor,
            &prov,
        )
        .unwrap();

        prov.verify_provenance(&bound.build_provenance, &model_digest)
            .unwrap();
        assert_eq!(
            bound.afir.runtime_attestation_digest.as_deref(),
            Some(bound.attestation_report.digest_hex().as_str())
        );
        assert_eq!(
            bound.afir.build_provenance_ref.as_deref(),
            Some(bound.build_provenance.link_ref().as_str())
        );
    }

    #[test]
    fn test_provenance_digest_mismatch_rejected() {
        let prov = LocalProvenanceVerifier::default();
        let steps = vec![BuildStep {
            name: "build".into(),
            command_sha256: [0x11u8; 32],
        }];
        let stmt = prov
            .generate_provenance("model.gguf", &[0x01u8; 32], &steps, &[])
            .unwrap();
        assert_eq!(
            prov.verify_provenance(&stmt, &[0x02u8; 32]),
            Err(ProvenanceError::DigestMismatch)
        );
    }
}
