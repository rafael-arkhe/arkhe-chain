use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova transparente Halo2-IPA (curvas Pasta, sem trusted setup).
pub const HALO2_IPA_PROOF_SYSTEM: &str = "Halo2-IPA";

/// Identificador legado do sistema Halo2-KZG, explicitamente rejeitado como não implementado.
pub const LEGACY_HALO2_KZG_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Prova ZKML opcional (certeza matemática forte, overhead elevado).
/// Utilizada seletivamente em rotas críticas de verificação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // ex.: "Halo2-IPA" ou "RISC0-STARK"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Erros tipados fail-closed retornados por [`ZkmlVerifier`] e [`ZkmlBackend`].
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

/// Backend fail-closed padrão utilizado quando nenhum verificador ZKML com lista de permissões é configurado.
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

#[cfg(feature = "zkml-halo2-ipa")]
#[path = "zkml_ipa.rs"]
mod halo2_ipa;

#[cfg(feature = "zkml-halo2-ipa")]
pub use halo2_ipa::{
    commit_quantized_input, commit_quantized_model, commit_quantized_output,
    evaluate_quantized_mlp, Halo2IpaZkmlBackend, Halo2IpaZkmlProver, QuantizedMlpWeights,
    QuantizedModelArchitecture, VerifiedQuantizedInferenceProof, QUANTIZED_MLP_HIDDEN_DIM,
    QUANTIZED_MLP_INPUT_DIM, QUANTIZED_MLP_OUTPUT_DIM,
};

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
mod risc0_stark {
    use arkhe_core::Digest32;
    use risc0_zkvm::{Digest as Risc0Digest, Receipt};
    use serde::{Deserialize, Serialize};

    use super::{ZkmlBackend, ZkmlError, ZkmlProof, RISC0_PROOF_SYSTEM};

    const RISC0_ENVELOPE_MAGIC: &[u8; 21] = b"ARKHE-RISC0-STARK-v2:";

    /// Estrutura pública decodificada do `Receipt::journal` de um convidado RISC0 zkVM.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Risc0ZkmlJournal {
        pub model_commitment: Digest32,
        pub input_digest: Digest32,
        pub output_digest: Digest32,
    }

    /// Envelope serializado contendo o `image_id` e o `risc0_zkvm::Receipt` real.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct Risc0ProofEnvelope {
        pub image_id: Digest32,
        pub receipt: Receipt,
    }

    /// Backend criptográfico real para verificação de recibos RISC0-STARK via `risc0-zkvm`,
    /// habilitado via feature `zkml-risc0` (compilado com `disable-dev-mode`).
    ///
    /// Exige uma lista de permissões não vazia de `image_id` e falha de forma fechada
    /// quando vazia ou quando o `image_id` não está autorizado.
    #[derive(Clone, Debug)]
    pub struct Risc0ZkmlBackend {
        /// Lista obrigatória de `image_id` permitidos.
        /// Uma lista vazia sempre falha de forma fechada.
        pub allowed_image_ids: Vec<Digest32>,
    }

    impl Risc0ZkmlBackend {
        pub fn new(allowed_image_ids: Vec<Digest32>) -> Self {
            Self { allowed_image_ids }
        }

        pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Self {
            Self::new(allowed_image_ids)
        }

        /// Empacota um `risc0_zkvm::Receipt` real no formato de envelope aceito por
        /// [`Risc0ZkmlBackend::verify`].
        pub fn encode_receipt(
            image_id: Digest32,
            model_commitment: Digest32,
            receipt: &Receipt,
        ) -> Result<ZkmlProof, ZkmlError> {
            let envelope = Risc0ProofEnvelope {
                image_id,
                receipt: receipt.clone(),
            };
            let json =
                serde_json::to_vec(&envelope).map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("falha ao serializar recibo RISC0-STARK: {e}"),
                })?;
            let mut proof_bytes = Vec::with_capacity(RISC0_ENVELOPE_MAGIC.len() + json.len());
            proof_bytes.extend_from_slice(RISC0_ENVELOPE_MAGIC);
            proof_bytes.extend_from_slice(&json);
            Ok(ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment,
                proof_bytes,
            })
        }
    }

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
                    reason:
                        "lista de permissões de image_id RISC0-STARK está vazia; falhando de forma fechada"
                            .to_string(),
                });
            }
            if !proof.proof_bytes.starts_with(RISC0_ENVELOPE_MAGIC) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho do recibo RISC0-STARK inválido".to_string(),
                });
            }

            let envelope: Risc0ProofEnvelope = serde_json::from_slice(
                &proof.proof_bytes[RISC0_ENVELOPE_MAGIC.len()..],
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("falha ao desserializar envelope RISC0-STARK: {e}"),
            })?;

            if !self.allowed_image_ids.contains(&envelope.image_id) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "image_id RISC0 não autorizado na lista de permissões".to_string(),
                });
            }

            let risc0_image_id = Risc0Digest::from_bytes(*envelope.image_id.as_bytes());
            envelope
                .receipt
                .verify(risc0_image_id)
                .map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("verificação criptográfica RISC0-STARK falhou: {e}"),
                })?;

            let journal: Risc0ZkmlJournal =
                envelope
                    .receipt
                    .journal
                    .decode()
                    .map_err(|e| ZkmlError::VerificationFailed {
                        reason: format!("falha ao decodificar journal RISC0-STARK: {e}"),
                    })?;

            if journal.model_commitment != proof.model_commitment
                || journal.input_digest != *input_digest
                || journal.output_digest != *output_digest
            {
                return Err(ZkmlError::VerificationFailed {
                    reason: "journal RISC0-STARK diverge dos digests de modelo, entrada e saída"
                        .to_string(),
                });
            }

            Ok(())
        }
    }
}

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub use risc0_stark::{Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal};

/// Backend composto que roteia provas Halo2-IPA e RISC0-STARK para seus respectivos
/// verificadores criptográficos reais com listas de permissões explícitas.
#[cfg(all(
    feature = "zkml-halo2-ipa",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
#[derive(Clone, Debug)]
pub struct CompositeZkmlBackend {
    halo2_ipa: Halo2IpaZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(
    feature = "zkml-halo2-ipa",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
impl CompositeZkmlBackend {
    pub fn new(halo2_ipa: Halo2IpaZkmlBackend, risc0: Risc0ZkmlBackend) -> Self {
        Self { halo2_ipa, risc0 }
    }

    pub fn with_allowlists(
        allowed_vk_digests: Vec<Digest32>,
        allowed_image_ids: Vec<Digest32>,
    ) -> Self {
        Self {
            halo2_ipa: Halo2IpaZkmlBackend::with_allowed_vk_digests(allowed_vk_digests),
            risc0: Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids),
        }
    }
}

#[cfg(all(
    feature = "zkml-halo2-ipa",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
impl ZkmlBackend for CompositeZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        match proof.proof_system.as_str() {
            HALO2_IPA_PROOF_SYSTEM => self.halo2_ipa.verify(proof, input_digest, output_digest),
            RISC0_PROOF_SYSTEM => self.risc0.verify(proof, input_digest, output_digest),
            _ => Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            }),
        }
    }
}

/// Verificador ZKML fail-closed que delega para um [`ZkmlBackend`] explicitamente configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador estritamente fail-closed ([`FailClosedZkmlBackend`]).
    ///
    /// Nenhum backend criptográfico é habilitado sem uma lista de permissões explícita
    /// de chaves de verificação ou `image_id`s.
    pub fn new() -> Self {
        Self::fail_closed()
    }

    /// Cria um verificador estritamente fail-closed respaldado por [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador respaldado pelo backend transparente Halo2-IPA (curvas Pasta,
    /// sem trusted setup) com lista de permissões obrigatória de digests de `VerifyingKey`.
    #[cfg(feature = "zkml-halo2-ipa")]
    pub fn halo2_ipa(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self::with_backend(Halo2IpaZkmlBackend::with_allowed_vk_digests(
            allowed_vk_digests,
        ))
    }

    /// Cria um verificador respaldado pelo backend real RISC0-STARK
    /// com lista de permissões obrigatória de `image_id`s.
    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    pub fn risc0_stark(allowed_image_ids: Vec<Digest32>) -> Self {
        Self::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids))
    }

    /// Cria um verificador composto que aceita provas Halo2-IPA e RISC0-STARK
    /// com listas de permissões explícitas para ambos os sistemas.
    #[cfg(all(
        feature = "zkml-halo2-ipa",
        feature = "zkml-risc0",
        not(target_arch = "wasm32")
    ))]
    pub fn composite(allowed_vk_digests: Vec<Digest32>, allowed_image_ids: Vec<Digest32>) -> Self {
        Self::with_backend(CompositeZkmlBackend::with_allowlists(
            allowed_vk_digests,
            allowed_image_ids,
        ))
    }

    /// Cria um verificador respaldado por uma implementação concreta de [`ZkmlBackend`].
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
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        assert_eq!(
            verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            })
        );
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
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
                        reason: "invalid ipa check".into(),
                    })
                }
            }
        }

        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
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
                reason: "invalid ipa check".into(),
            })
        );
    }

    #[cfg(feature = "zkml-halo2-ipa")]
    fn sample_quantized_weights() -> QuantizedMlpWeights {
        QuantizedMlpWeights {
            w1: [
                [3, -2, 5, 1],
                [-4, 6, -1, 2],
                [2, 1, -3, -5],
                [-1, -2, 4, 3],
            ],
            b1: [10, -5, 4, -8],
            w2: [[2, -3, 1, 4], [-1, 5, -2, 3]],
            b2: [7, -3],
        }
    }

    #[cfg(feature = "zkml-halo2-ipa")]
    #[test]
    fn halo2_ipa_proves_quantized_inference_and_rejects_any_tampering() {
        let weights = sample_quantized_weights();
        // Inclui entradas positivas e negativas para exercitar ambos os ramos da ativação ReLU.
        let input = [4, -7, 3, -2];
        let expected_output = evaluate_quantized_mlp(&weights, &input);

        let bundle = Halo2IpaZkmlProver::prove_quantized_mlp(&weights, &input)
            .expect("prova transparente Halo2-IPA deve ser gerada");
        assert_eq!(bundle.output, expected_output);
        assert_eq!(bundle.proof.proof_system, HALO2_IPA_PROOF_SYSTEM);

        let vk = Halo2IpaZkmlProver::verifying_key_digest(QuantizedModelArchitecture::Mlp4x4x2);
        assert_eq!(bundle.vk_digest, vk);

        // Verificador padrão sem lista de permissões falha de forma fechada.
        assert!(matches!(
            ZkmlVerifier::new().verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::UnimplementedProofSystem { .. })
        ));

        // Lista de permissões com VK confiável aceita a prova transparente Halo2-IPA.
        let pinned = ZkmlVerifier::halo2_ipa(vec![vk]);
        assert!(pinned
            .verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest)
            .is_ok());

        // 1. Alterar qualquer único peso (w1, b1, w2, b2) do modelo invalida a verificação.
        let mut altered_w1 = weights.clone();
        altered_w1.w1[0][0] += 1;
        let mut wrong_w1_proof = bundle.proof.clone();
        wrong_w1_proof.model_commitment = commit_quantized_model(&altered_w1);
        assert!(matches!(
            pinned.verify(&wrong_w1_proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let mut altered_b1 = weights.clone();
        altered_b1.b1[2] -= 1;
        let mut wrong_b1_proof = bundle.proof.clone();
        wrong_b1_proof.model_commitment = commit_quantized_model(&altered_b1);
        assert!(matches!(
            pinned.verify(&wrong_b1_proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let mut altered_w2 = weights.clone();
        altered_w2.w2[1][3] += 1;
        let mut wrong_w2_proof = bundle.proof.clone();
        wrong_w2_proof.model_commitment = commit_quantized_model(&altered_w2);
        assert!(matches!(
            pinned.verify(&wrong_w2_proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let mut altered_b2 = weights.clone();
        altered_b2.b2[0] += 1;
        let mut wrong_b2_proof = bundle.proof.clone();
        wrong_b2_proof.model_commitment = commit_quantized_model(&altered_b2);
        assert!(matches!(
            pinned.verify(&wrong_b2_proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Limites de quantização são validados antes de provar.
        let mut out_of_range = weights.clone();
        out_of_range.w1[0][0] = 128;
        assert!(matches!(
            Halo2IpaZkmlProver::prove_quantized_mlp(&out_of_range, &input),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 2. Alterar qualquer único elemento de entrada invalida a verificação.
        let mut altered_input = input;
        altered_input[1] += 1;
        let altered_input_digest = commit_quantized_input(&altered_input);
        assert!(matches!(
            pinned.verify(&bundle.proof, &altered_input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 3. Alterar qualquer digest de saída (forjando logits) invalida a verificação.
        let altered_output = [bundle.output[0] + 1, bundle.output[1]];
        let altered_output_digest = commit_quantized_output(&altered_output);
        assert!(matches!(
            pinned.verify(&bundle.proof, &bundle.input_digest, &altered_output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. Prova adulterada falha na verificação criptográfica IPA.
        let mut tampered = bundle.proof.clone();
        let last = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last] ^= 0xFF;
        assert!(matches!(
            pinned.verify(&tampered, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. Lista de permissões vazia falha de forma fechada.
        let empty_allowlist = ZkmlVerifier::halo2_ipa(vec![]);
        assert!(matches!(
            empty_allowlist.verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 6. VK fora da lista de permissões falha de forma fechada.
        let untrusted_vk = ZkmlVerifier::halo2_ipa(vec![arkhe_core::hash_blake3(b"other-vk")]);
        assert!(matches!(
            untrusted_vk.verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 7. Envelopes legados `Halo2-KZG` e `ARKHE-HALO2-KZG-v2` são rejeitados com UnimplementedProofSystem.
        let mut legacy_kzg_bytes = b"ARKHE-HALO2-KZG-v2".to_vec();
        legacy_kzg_bytes.extend_from_slice(vk.as_bytes());
        legacy_kzg_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x40]);
        legacy_kzg_bytes.extend_from_slice(&[0xAA; 64]);

        let legacy_kzg_proof = ZkmlProof {
            proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            model_commitment: bundle.model_commitment,
            proof_bytes: legacy_kzg_bytes.clone(),
        };
        assert_eq!(
            pinned.verify(
                &legacy_kzg_proof,
                &bundle.input_digest,
                &bundle.output_digest
            ),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            })
        );

        let disguised_legacy_kzg = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: bundle.model_commitment,
            proof_bytes: legacy_kzg_bytes,
        };
        assert_eq!(
            pinned.verify(
                &disguised_legacy_kzg,
                &bundle.input_digest,
                &bundle.output_digest
            ),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            })
        );
    }

    #[cfg(feature = "zkml-halo2-ipa")]
    #[test]
    #[ignore = "benchmark manual: execute com `cargo test --release -p arkhe-spice --features zkml-halo2-ipa halo2_ipa_benchmark_native -- --ignored --nocapture`"]
    fn halo2_ipa_benchmark_native() {
        use std::time::Instant;

        let weights = sample_quantized_weights();
        let input = [4, -7, 3, -2];

        let t_setup = Instant::now();
        let vk = Halo2IpaZkmlProver::verifying_key_digest(QuantizedModelArchitecture::Mlp4x4x2);
        let setup_ms = t_setup.elapsed().as_secs_f64() * 1000.0;

        let verifier = ZkmlVerifier::halo2_ipa(vec![vk]);

        const ITERS: usize = 5;
        let mut prove_total_ms = 0.0;
        let mut verify_total_ms = 0.0;
        let mut proof_size = 0usize;

        for _ in 0..ITERS {
            let t_prove = Instant::now();
            let bundle = Halo2IpaZkmlProver::prove_quantized_mlp(&weights, &input)
                .expect("prova Halo2-IPA deve ser gerada");
            prove_total_ms += t_prove.elapsed().as_secs_f64() * 1000.0;
            proof_size = bundle.proof.proof_bytes.len();

            let t_verify = Instant::now();
            verifier
                .verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest)
                .expect("prova Halo2-IPA deve verificar");
            verify_total_ms += t_verify.elapsed().as_secs_f64() * 1000.0;
        }

        println!(
            "HALO2-IPA BENCHMARK (native, Mlp4x4x2, k=11): setup={:.2}ms prove_avg={:.2}ms verify_avg={:.2}ms proof_bytes={}",
            setup_ms,
            prove_total_ms / ITERS as f64,
            verify_total_ms / ITERS as f64,
            proof_size
        );
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn risc0_backend_rejects_forged_blake3_fake_receipt_groth16_and_untrusted_image_id() {
        use risc0_zkvm::sha::Digestible;
        use risc0_zkvm::{
            Digest as Risc0Digest, FakeReceipt, Groth16Receipt, Groth16ReceiptVerifierParameters,
            InnerReceipt, Journal, Receipt, ReceiptClaim,
        };

        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let risc0_id = Risc0Digest::from_bytes(*image_id.as_bytes());
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        // Verifica codificação e decodificação canônica do journal RISC0.
        let expected_journal = Risc0ZkmlJournal {
            model_commitment: model,
            input_digest: in_d,
            output_digest: out_d,
        };
        let journal_words =
            risc0_zkvm::serde::to_vec(&expected_journal).expect("serialização do journal RISC0");
        let journal_bytes: Vec<u8> = journal_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let decoded: Risc0ZkmlJournal = Journal::new(journal_bytes.clone())
            .decode()
            .expect("decodificação do journal RISC0");
        assert_eq!(decoded, expected_journal);

        let verifier = ZkmlVerifier::risc0_stark(vec![image_id]);

        // 1. Selo BLAKE3 forjado legado (`ARKHE-RISC0-v1`) é sempre rejeitado.
        let mut forged = b"ARKHE-RISC0-v1".to_vec();
        forged.extend_from_slice(image_id.as_bytes());
        forged.extend_from_slice(&[0xBB; 64]);
        let forged_proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: forged,
        };
        assert!(matches!(
            verifier.verify(&forged_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 2. FakeReceipt deve ser rejeitado mesmo com image_id autorizado (disable-dev-mode ativo).
        let claim = ReceiptClaim::ok(risc0_id, journal_bytes.clone());
        let fake_receipt = Receipt::new(
            InnerReceipt::Fake(FakeReceipt::new(claim.clone())),
            journal_bytes.clone(),
        );
        let fake_proof = Risc0ZkmlBackend::encode_receipt(image_id, model, &fake_receipt)
            .expect("empacotamento do envelope RISC0");
        assert!(matches!(
            verifier.verify(&fake_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 3. Groth16Receipt com selo forjado falha na verificação criptográfica real.
        let forged_groth16 = Receipt::new(
            InnerReceipt::Groth16(Groth16Receipt::new(
                vec![0x42; 256],
                claim.into(),
                Groth16ReceiptVerifierParameters::default().digest(),
            )),
            journal_bytes,
        );
        let forged_groth16_proof =
            Risc0ZkmlBackend::encode_receipt(image_id, model, &forged_groth16)
                .expect("empacotamento do envelope Groth16");
        assert!(matches!(
            verifier.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. image_id fora da lista de permissões é rejeitado antes da verificação criptográfica.
        let untrusted = ZkmlVerifier::risc0_stark(vec![arkhe_core::hash_blake3(b"other-image-id")]);
        assert!(matches!(
            untrusted.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. Lista de permissões vazia falha de forma fechada.
        let empty = ZkmlVerifier::risc0_stark(vec![]);
        assert!(matches!(
            empty.verify(&forged_groth16_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[cfg(all(
        feature = "zkml-halo2-ipa",
        feature = "zkml-risc0",
        not(target_arch = "wasm32")
    ))]
    #[test]
    fn composite_backend_routes_halo2_ipa_and_risc0_with_mandatory_allowlists() {
        let vk = Halo2IpaZkmlProver::verifying_key_digest(QuantizedModelArchitecture::Mlp4x4x2);
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let weights = sample_quantized_weights();
        let input = [1, -2, 3, -4];

        let composite = ZkmlVerifier::composite(vec![vk], vec![image_id]);

        let bundle = Halo2IpaZkmlProver::prove_quantized_mlp(&weights, &input)
            .expect("prova Halo2-IPA transparente deve ser gerada");
        assert!(composite
            .verify(&bundle.proof, &bundle.input_digest, &bundle.output_digest)
            .is_ok());

        let forged_risc0 = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: bundle.model_commitment,
            proof_bytes: b"ARKHE-RISC0-v1forged".to_vec(),
        };
        assert!(matches!(
            composite.verify(&forged_risc0, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let legacy_kzg = ZkmlProof {
            proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            model_commitment: bundle.model_commitment,
            proof_bytes: b"ARKHE-HALO2-KZG-v2legacy".to_vec(),
        };
        assert_eq!(
            composite.verify(&legacy_kzg, &bundle.input_digest, &bundle.output_digest),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: LEGACY_HALO2_KZG_PROOF_SYSTEM.into(),
            })
        );
    }
}
