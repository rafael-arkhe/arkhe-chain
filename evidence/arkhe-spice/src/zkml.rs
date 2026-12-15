use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
#[cfg(feature = "zkml-risc0")]
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Identificador canônico do sistema de prova Halo2-KZG.
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova Halo2-IPA.
pub const HALO2_IPA_PROOF_SYSTEM: &str = "Halo2-IPA";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Tamanho máximo aceito para o selo serializado de um recibo STARK RISC Zero (4 MiB).
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_SEAL_BYTES: usize = 4 * 1024 * 1024;

/// Tamanho máximo aceito para o journal público de um recibo STARK RISC Zero (16 KiB).
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_JOURNAL_BYTES: usize = 16 * 1024;

/// Tamanho máximo aceito para o envelope serializado em [`ZkmlProof::proof_bytes`].
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_PROOF_BYTES: usize = MAX_RISC0_SEAL_BYTES + MAX_RISC0_JOURNAL_BYTES + 1024;

/// Prova ZKML opcional usada seletivamente para verificação criptográfica de inferência.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String,
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Erros tipados com falha fechada retornados por [`ZkmlVerifier`] e [`ZkmlBackend`].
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

/// Backend criptográfico plugável para verificação de provas ZKML (por exemplo, RISC Zero STARK).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Backend padrão com falha fechada usado enquanto nenhum backend criptográfico estiver configurado.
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

/// Journal público comprometido pelo programa guest RISC Zero ZKML.
#[cfg(feature = "zkml-risc0")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risc0ZkmlJournal {
    pub model_commitment: Digest32,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
}

/// Envelope serializado de recibo STARK RISC Zero transportado em [`ZkmlProof::proof_bytes`].
#[cfg(feature = "zkml-risc0")]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Risc0ZkmlReceiptEnvelope {
    pub image_id: Digest32,
    pub seal_bytes: Vec<u8>,
    pub journal_bytes: Vec<u8>,
}

/// Backend criptográfico para verificação real de recibos RISC Zero STARK (`zkml-risc0`).
///
/// Exige uma lista não vazia de `image_id` fixados pelo operador. O valor `Default`
/// mantém uma lista vazia e falha de forma fechada em qualquer chamada de verificação.
#[cfg(feature = "zkml-risc0")]
#[derive(Clone, Debug, Default)]
pub struct Risc0ZkmlBackend {
    allowed_image_ids: Vec<Digest32>,
}

#[cfg(feature = "zkml-risc0")]
impl Risc0ZkmlBackend {
    /// Cria um verificador RISC Zero STARK exigindo pelo menos um `image_id` não nulo fixado.
    pub fn new(allowed_image_ids: Vec<Digest32>) -> Result<Self, ZkmlError> {
        if allowed_image_ids.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "a lista allowed_image_ids do backend RISC0 não pode estar vazia"
                    .to_string(),
            });
        }
        if allowed_image_ids
            .iter()
            .any(|id| bool::from(id.as_bytes().ct_eq(Digest32::ZERO.as_bytes())))
        {
            return Err(ZkmlError::VerificationFailed {
                reason: "image_id nulo (todo zeros) não é permitido na lista allowed_image_ids"
                    .to_string(),
            });
        }
        Ok(Self { allowed_image_ids })
    }

    /// Alias explícito para [`Self::new`] que valida a lista não vazia de `image_id` permitidos.
    pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Result<Self, ZkmlError> {
        Self::new(allowed_image_ids)
    }

    /// Retorna os digests `image_id` fixados para este verificador.
    pub fn allowed_image_ids(&self) -> &[Digest32] {
        &self.allowed_image_ids
    }

    fn is_image_id_allowed(&self, candidate: &Digest32) -> bool {
        if bool::from(candidate.as_bytes().ct_eq(Digest32::ZERO.as_bytes())) {
            return false;
        }
        let mut allowed = false;
        for pinned in &self.allowed_image_ids {
            allowed |= bool::from(pinned.as_bytes().ct_eq(candidate.as_bytes()));
        }
        allowed
    }
}

#[cfg(feature = "zkml-risc0")]
impl ZkmlBackend for Risc0ZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        if proof.proof_system != RISC0_PROOF_SYSTEM {
            return Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            });
        }
        if self.allowed_image_ids.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "a lista allowed_image_ids do backend RISC0 está vazia; falhando fechado"
                    .to_string(),
            });
        }
        if proof.proof_bytes.len() > MAX_RISC0_PROOF_BYTES {
            return Err(ZkmlError::VerificationFailed {
                reason: "envelope de recibo RISC0 excede o limite máximo de bytes".to_string(),
            });
        }

        let (envelope, remainder) = postcard::take_from_bytes::<Risc0ZkmlReceiptEnvelope>(
            &proof.proof_bytes,
        )
        .map_err(|_| ZkmlError::VerificationFailed {
            reason: "envelope de recibo RISC0 malformado".to_string(),
        })?;
        if !remainder.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "envelope de recibo RISC0 contém bytes excedentes".to_string(),
            });
        }

        if !self.is_image_id_allowed(&envelope.image_id) {
            return Err(ZkmlError::VerificationFailed {
                reason: "image_id RISC0 não autorizado na lista de permissões".to_string(),
            });
        }

        if envelope.seal_bytes.is_empty()
            || envelope.seal_bytes.len() > MAX_RISC0_SEAL_BYTES
            || envelope.journal_bytes.is_empty()
            || envelope.journal_bytes.len() > MAX_RISC0_JOURNAL_BYTES
        {
            return Err(ZkmlError::VerificationFailed {
                reason: "selo ou journal do recibo RISC0 fora dos limites estritos de tamanho"
                    .to_string(),
            });
        }

        let (inner, seal_remainder) = postcard::take_from_bytes::<risc0_zkvm::InnerReceipt>(
            &envelope.seal_bytes,
        )
        .map_err(|_| ZkmlError::VerificationFailed {
            reason: "selo de recibo RISC Zero malformado".to_string(),
        })?;
        if !seal_remainder.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "selo de recibo RISC Zero contém bytes excedentes".to_string(),
            });
        }
        if matches!(inner, risc0_zkvm::InnerReceipt::Fake(_)) {
            return Err(ZkmlError::VerificationFailed {
                reason: "recibos zkVM simulados (InnerReceipt::Fake) são rejeitados".to_string(),
            });
        }

        let risc0_receipt = risc0_zkvm::Receipt::new(inner, envelope.journal_bytes.clone());
        let image_id_digest = risc0_zkvm::Digest::from_bytes(*envelope.image_id.as_bytes());
        risc0_receipt
            .verify(image_id_digest)
            .map_err(|_| ZkmlError::VerificationFailed {
                reason: "falha na verificação criptográfica do recibo STARK RISC Zero".to_string(),
            })?;

        let (journal, journal_remainder) = postcard::take_from_bytes::<Risc0ZkmlJournal>(
            &envelope.journal_bytes,
        )
        .map_err(|_| ZkmlError::VerificationFailed {
            reason: "journal público do recibo RISC Zero malformado".to_string(),
        })?;
        if !journal_remainder.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "journal público do recibo RISC Zero contém bytes excedentes".to_string(),
            });
        }

        let matches_model = bool::from(
            journal
                .model_commitment
                .as_bytes()
                .ct_eq(proof.model_commitment.as_bytes()),
        );
        let matches_input = bool::from(
            journal
                .input_digest
                .as_bytes()
                .ct_eq(input_digest.as_bytes()),
        );
        let matches_output = bool::from(
            journal
                .output_digest
                .as_bytes()
                .ct_eq(output_digest.as_bytes()),
        );
        if !(matches_model && matches_input && matches_output) {
            return Err(ZkmlError::VerificationFailed {
                reason: "journal RISC Zero diverge dos digests de modelo, entrada e saída"
                    .to_string(),
            });
        }

        Ok(())
    }
}

/// Verificador ZKML com falha fechada que delega para um [`ZkmlBackend`] configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador com falha fechada por padrão ([`FailClosedZkmlBackend`]).
    ///
    /// Para habilitar verificação criptográfica RISC Zero STARK, configure explicitamente
    /// via [`Self::risc0_stark`] ou [`Self::with_backend`] com `image_id`s fixados.
    pub fn new() -> Self {
        Self::fail_closed()
    }

    /// Cria um verificador estritamente com falha fechada usando [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador configurado com [`Risc0ZkmlBackend`] e `image_id`s fixados.
    #[cfg(feature = "zkml-risc0")]
    pub fn risc0_stark(allowed_image_ids: Vec<Digest32>) -> Result<Self, ZkmlError> {
        let backend = Risc0ZkmlBackend::new(allowed_image_ids)?;
        Ok(Self::with_backend(backend))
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

    #[test]
    fn default_verifier_fails_closed_on_forged_proofs() {
        let verifier = ZkmlVerifier::default();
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

        assert_eq!(
            verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );

        let risc0_proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: vec![0xAA; 64],
        };
        assert_eq!(
            verifier.verify(&risc0_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: RISC0_PROOF_SYSTEM.into(),
            })
        );
    }

    #[test]
    fn rejects_forged_legacy_halo2_blake3_envelope() {
        let vk = arkhe_core::hash_blake3(b"halo2-vk-llama3");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");
        let commitment = [0xABu8; 48];

        let mut hasher = blake3::Hasher::new();
        hasher.update(b"ARKHE:ZKML:HALO2:v1:");
        hasher.update(vk.as_bytes());
        hasher.update(model.as_bytes());
        hasher.update(in_d.as_bytes());
        hasher.update(out_d.as_bytes());
        hasher.update(&(commitment.len() as u32).to_be_bytes());
        hasher.update(&commitment);
        let tag = hasher.finalize();

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment.len());
        proof_bytes.extend_from_slice(b"ARKHE-HALO2-v1");
        proof_bytes.extend_from_slice(vk.as_bytes());
        proof_bytes.extend_from_slice(tag.as_bytes());
        proof_bytes.extend_from_slice(&commitment);

        let forged_halo2 = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment: model,
            proof_bytes,
        };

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

        let mut journal_hasher = blake3::Hasher::new();
        journal_hasher.update(b"ARKHE:ZKML:RISC0:JOURNAL:v1:");
        journal_hasher.update(model.as_bytes());
        journal_hasher.update(in_d.as_bytes());
        journal_hasher.update(out_d.as_bytes());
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

        let forged_risc0 = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.to_string(),
            model_commitment: model,
            proof_bytes,
        };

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
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: Vec::new(),
        };
        assert_eq!(
            verifier.verify(&proof, &Digest32::ZERO, &Digest32::ZERO),
            Err(ZkmlError::EmptyProof)
        );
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
                        reason: "invalid proof".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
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
                reason: "invalid proof".into(),
            })
        );
    }

    #[cfg(feature = "zkml-risc0")]
    mod risc0_tests {
        use super::*;

        const REAL_RISC0_RECEIPT_FIXTURE: &[u8] =
            include_bytes!("../tests/fixtures/risc0_zkml_receipt.bin");
        const REAL_RISC0_IMAGE_ID_HEX: &str =
            "0530443db7ae3df948c526587d3499cd3b1197c23214e8386b34dff0b98b9926";

        fn fixture_digests() -> (Digest32, Digest32, Digest32, Digest32) {
            let image_id = Digest32::from_hex(REAL_RISC0_IMAGE_ID_HEX).expect("valid hex image_id");
            let model = arkhe_core::hash_blake3(b"arkhe-spice-risc0-fixture-model-v1");
            let input = arkhe_core::hash_blake3(b"arkhe-spice-risc0-fixture-input-v1");
            let output = arkhe_core::hash_blake3(b"arkhe-spice-risc0-fixture-output-v1");
            (image_id, model, input, output)
        }

        fn fixture_proof(model: Digest32) -> ZkmlProof {
            ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: REAL_RISC0_RECEIPT_FIXTURE.to_vec(),
            }
        }

        #[test]
        fn risc0_backend_rejects_empty_and_zero_allowlists() {
            assert!(matches!(
                Risc0ZkmlBackend::new(vec![]),
                Err(ZkmlError::VerificationFailed { .. })
            ));
            assert!(matches!(
                Risc0ZkmlBackend::new(vec![Digest32::ZERO]),
                Err(ZkmlError::VerificationFailed { .. })
            ));
            assert!(matches!(
                ZkmlVerifier::risc0_stark(vec![]),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            let (_image_id, model, input, output) = fixture_digests();
            let proof = fixture_proof(model);
            let default_backend = Risc0ZkmlBackend::default();
            assert!(matches!(
                default_backend.verify(&proof, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }

        #[test]
        fn risc0_backend_accepts_real_stark_receipt_fixture() {
            let (image_id, model, input, output) = fixture_digests();
            let proof = fixture_proof(model);

            // ZkmlVerifier::default() permanece fail-closed mesmo com feature zkml-risc0.
            assert_eq!(
                ZkmlVerifier::default().verify(&proof, &input, &output),
                Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: RISC0_PROOF_SYSTEM.into(),
                })
            );

            let verifier =
                ZkmlVerifier::risc0_stark(vec![image_id]).expect("pinned image_id must succeed");
            assert!(verifier.verify(&proof, &input, &output).is_ok());
        }

        #[test]
        fn risc0_backend_rejects_unpinned_image_id() {
            let (_image_id, model, input, output) = fixture_digests();
            let proof = fixture_proof(model);
            let other_image_id = arkhe_core::hash_blake3(b"different-guest-image");

            let verifier = ZkmlVerifier::risc0_stark(vec![other_image_id]).unwrap();
            assert!(matches!(
                verifier.verify(&proof, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }

        #[test]
        fn risc0_backend_rejects_mutated_journal_digests_and_tampered_seal() {
            let (image_id, model, input, output) = fixture_digests();
            let proof = fixture_proof(model);
            let verifier = ZkmlVerifier::risc0_stark(vec![image_id]).unwrap();

            // Wrong output_digest
            let wrong_output = arkhe_core::hash_blake3(b"mutated-output");
            assert!(matches!(
                verifier.verify(&proof, &input, &wrong_output),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // Wrong input_digest
            let wrong_input = arkhe_core::hash_blake3(b"mutated-input");
            assert!(matches!(
                verifier.verify(&proof, &wrong_input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // Wrong model_commitment
            let mut wrong_model = proof.clone();
            wrong_model.model_commitment = arkhe_core::hash_blake3(b"mutated-model");
            assert!(matches!(
                verifier.verify(&wrong_model, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // Mutated journal_bytes inside envelope
            let mut env: Risc0ZkmlReceiptEnvelope =
                postcard::from_bytes(&proof.proof_bytes).unwrap();
            env.journal_bytes[0] ^= 0xFF;
            let tampered_journal = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&env).unwrap(),
            };
            assert!(matches!(
                verifier.verify(&tampered_journal, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // Mutated seal_bytes inside envelope
            let mut env: Risc0ZkmlReceiptEnvelope =
                postcard::from_bytes(&proof.proof_bytes).unwrap();
            let mid = env.seal_bytes.len() / 2;
            env.seal_bytes[mid] ^= 0xFF;
            let tampered_seal = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&env).unwrap(),
            };
            assert!(matches!(
                verifier.verify(&tampered_seal, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }

        #[test]
        fn risc0_backend_rejects_inner_receipt_fake() {
            let (image_id, model, input, output) = fixture_digests();
            let journal = Risc0ZkmlJournal {
                model_commitment: model,
                input_digest: input,
                output_digest: output,
            };
            let journal_bytes = postcard::to_allocvec(&journal).unwrap();
            let fake_inner = risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(
                risc0_zkvm::MaybePruned::Pruned(risc0_zkvm::Digest::ZERO),
            ));
            let seal_bytes = postcard::to_allocvec(&fake_inner).unwrap();
            let envelope = Risc0ZkmlReceiptEnvelope {
                image_id,
                seal_bytes,
                journal_bytes,
            };
            let fake_proof = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&envelope).unwrap(),
            };

            let verifier = ZkmlVerifier::risc0_stark(vec![image_id]).unwrap();
            let err = verifier
                .verify(&fake_proof, &input, &output)
                .expect_err("InnerReceipt::Fake must be rejected");
            assert!(matches!(err, ZkmlError::VerificationFailed { .. }));
        }

        #[test]
        fn risc0_backend_rejects_forged_legacy_blake3_envelope() {
            let (image_id, model, input, output) = fixture_digests();

            let mut jh = blake3::Hasher::new();
            jh.update(b"ARKHE:ZKML:RISC0:JOURNAL:v1:");
            jh.update(model.as_bytes());
            jh.update(input.as_bytes());
            jh.update(output.as_bytes());
            let journal_hash = *jh.finalize().as_bytes();

            let mut sh = blake3::Hasher::new();
            sh.update(b"ARKHE:ZKML:RISC0:SEAL:v1:");
            sh.update(image_id.as_bytes());
            sh.update(&journal_hash);
            let seal_hash = *sh.finalize().as_bytes();

            let mut legacy_bytes = Vec::with_capacity(14 + 32 + 32 + 32);
            legacy_bytes.extend_from_slice(b"ARKHE-RISC0-v1");
            legacy_bytes.extend_from_slice(image_id.as_bytes());
            legacy_bytes.extend_from_slice(&journal_hash);
            legacy_bytes.extend_from_slice(&seal_hash);

            let forged = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: legacy_bytes,
            };

            let verifier = ZkmlVerifier::risc0_stark(vec![image_id]).unwrap();
            assert!(matches!(
                verifier.verify(&forged, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }

        #[test]
        fn risc0_backend_enforces_strict_size_bounds() {
            let (image_id, model, input, output) = fixture_digests();
            let verifier = ZkmlVerifier::risc0_stark(vec![image_id]).unwrap();

            // Oversized outer proof_bytes
            let oversized_outer = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: vec![0u8; MAX_RISC0_PROOF_BYTES + 1],
            };
            assert!(matches!(
                verifier.verify(&oversized_outer, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // Oversized journal_bytes inside envelope
            let oversized_journal_env = Risc0ZkmlReceiptEnvelope {
                image_id,
                seal_bytes: vec![1u8; 32],
                journal_bytes: vec![0u8; MAX_RISC0_JOURNAL_BYTES + 1],
            };
            let oversized_journal = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.into(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&oversized_journal_env).unwrap(),
            };
            assert!(matches!(
                verifier.verify(&oversized_journal, &input, &output),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }
    }
}
