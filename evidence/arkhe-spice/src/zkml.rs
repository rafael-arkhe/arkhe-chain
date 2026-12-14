use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova Halo2-KZG.
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova Halo2-IPA.
pub const HALO2_IPA_PROOF_SYSTEM: &str = "Halo2-IPA";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Prova ZKML opcional (certeza matemática forte, alto custo computacional).
/// Utilizada seletivamente em blocos de verificação de alto risco.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // ex.: "Halo2-KZG" ou "RISC0-STARK"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Erros tipados de falha fechada retornados por [`ZkmlVerifier`] e [`ZkmlBackend`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZkmlError {
    #[error("os bytes da prova ZKML estão vazios")]
    EmptyProof,

    #[error(
        "sistema de prova ZKML '{proof_system}' não está implementado; falhando de forma fechada"
    )]
    UnimplementedProofSystem { proof_system: String },

    #[error("falha na verificação da prova ZKML: {reason}")]
    VerificationFailed { reason: String },
}

/// Backend criptográfico plugável para verificação de sistemas de prova ZKML (ex.: Halo2, RISC0).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Backend padrão com falha fechada usado quando nenhum verificador criptográfico real é injetado.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedZkmlBackend;

impl ZkmlBackend for FailClosedZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        _input_digest: &Digest32,
        _output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        Err(ZkmlError::UnimplementedProofSystem {
            proof_system: proof.proof_system.clone(),
        })
    }
}

/// Verificador ZKML com falha fechada que delega para um [`ZkmlBackend`] configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador padrão em modo estritamente fail-closed ([`FailClosedZkmlBackend`]).
    ///
    /// Chamadores que precisarem verificar provas criptográficas reais devem injetar
    /// uma implementação auditada de [`ZkmlBackend`] via [`ZkmlVerifier::with_backend`].
    pub fn new() -> Self {
        Self::fail_closed()
    }

    /// Cria um verificador estritamente fail-closed apoiado por [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador apoiado por uma implementação concreta de [`ZkmlBackend`].
    pub fn with_backend(backend: impl ZkmlBackend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
        }
    }

    pub fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        self.backend.verify(proof, input_digest, output_digest)
    }
}

impl Default for ZkmlVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Constrói um envelope `ARKHE-HALO2-v1` forjado apenas com BLAKE3 sobre digests públicos
    /// (formato legado aceito pelo stub removido `Halo2ZkmlBackend`).
    fn forge_legacy_halo2_envelope(
        vk_digest: &Digest32,
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
        commitment_bytes: &[u8],
    ) -> ZkmlProof {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:ZKML:HALO2:v1:");
        hasher.update(vk_digest.as_bytes());
        hasher.update(model_commitment.as_bytes());
        hasher.update(input_digest.as_bytes());
        hasher.update(output_digest.as_bytes());
        hasher.update(&(commitment_bytes.len() as u32).to_be_bytes());
        hasher.update(commitment_bytes);
        let tag = hasher.finalize();

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment_bytes.len());
        proof_bytes.extend_from_slice(b"ARKHE-HALO2-v1");
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(tag.as_bytes());
        proof_bytes.extend_from_slice(commitment_bytes);

        ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment: *model_commitment,
            proof_bytes,
        }
    }

    /// Constrói um envelope `ARKHE-RISC0-v1` forjado apenas com BLAKE3 sobre digests públicos
    /// (formato legado aceito pelo stub removido `Risc0ZkmlBackend`).
    fn forge_legacy_risc0_envelope(
        image_id: &Digest32,
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> ZkmlProof {
        let mut journal_hasher = blake3::Hasher::new();
        journal_hasher.update(b"ARKHE:ZKML:RISC0:JOURNAL:v1:");
        journal_hasher.update(model_commitment.as_bytes());
        journal_hasher.update(input_digest.as_bytes());
        journal_hasher.update(output_digest.as_bytes());
        let journal = journal_hasher.finalize();

        let mut seal_hasher = blake3::Hasher::new();
        seal_hasher.update(b"ARKHE:ZKML:RISC0:SEAL:v1:");
        seal_hasher.update(image_id.as_bytes());
        seal_hasher.update(journal.as_bytes());
        let seal = seal_hasher.finalize();

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + 32);
        proof_bytes.extend_from_slice(b"ARKHE-RISC0-v1");
        proof_bytes.extend_from_slice(image_id.as_bytes());
        proof_bytes.extend_from_slice(journal.as_bytes());
        proof_bytes.extend_from_slice(seal.as_bytes());

        ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.to_string(),
            model_commitment: *model_commitment,
            proof_bytes,
        }
    }

    #[test]
    fn default_verifier_fails_closed_on_forged_proofs() {
        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        for verifier in [ZkmlVerifier::new(), ZkmlVerifier::default()] {
            assert_eq!(
                verifier.verify(&proof, &in_d, &out_d),
                Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: HALO2_PROOF_SYSTEM.into(),
                })
            );
        }
    }

    #[test]
    fn rejects_forged_legacy_halo2_blake3_envelope() {
        let vk = arkhe_core::hash_blake3(b"halo2-vk-llama3");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let commitment = [0xABu8; 48];

        let forged_halo2 = forge_legacy_halo2_envelope(&vk, &model, &in_d, &out_d, &commitment);

        for verifier in [
            ZkmlVerifier::new(),
            ZkmlVerifier::default(),
            ZkmlVerifier::fail_closed(),
        ] {
            assert_eq!(
                verifier.verify(&forged_halo2, &in_d, &out_d),
                Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: HALO2_PROOF_SYSTEM.into(),
                })
            );
        }
    }

    #[test]
    fn rejects_forged_legacy_risc0_blake3_envelope() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let forged_risc0 = forge_legacy_risc0_envelope(&image_id, &model, &in_d, &out_d);

        for verifier in [
            ZkmlVerifier::new(),
            ZkmlVerifier::default(),
            ZkmlVerifier::fail_closed(),
        ] {
            assert_eq!(
                verifier.verify(&forged_risc0, &in_d, &out_d),
                Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: RISC0_PROOF_SYSTEM.into(),
                })
            );
        }
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: Vec::new(),
        };
        for verifier in [ZkmlVerifier::new(), ZkmlVerifier::default()] {
            assert_eq!(
                verifier.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
                Err(ZkmlError::EmptyProof)
            );
        }
    }

    #[test]
    fn delegates_to_configured_backend() {
        struct MockBackend {
            accept: bool,
        }
        impl ZkmlBackend for MockBackend {
            fn verify(
                &self,
                _proof: &ZkmlProof,
                _input_digest: &Digest32,
                _output_digest: &Digest32,
            ) -> Result<(), ZkmlError> {
                if self.accept {
                    Ok(())
                } else {
                    Err(ZkmlError::VerificationFailed {
                        reason: "invalid pairing check".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: vec![1, 2, 3],
        };

        let accepting = ZkmlVerifier::with_backend(MockBackend { accept: true });
        assert!(accepting
            .verify(&proof, &Digest32::ZERO, &Digest32::ZERO)
            .is_ok());

        let rejecting = ZkmlVerifier::with_backend(MockBackend { accept: false });
        assert_eq!(
            rejecting.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::VerificationFailed {
                reason: "invalid pairing check".into(),
            })
        );
    }
}
