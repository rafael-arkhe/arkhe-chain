use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova transparente Halo2-IPA (curvas Pasta, sem trusted setup).
pub const HALO2_IPA_PROOF_SYSTEM: &str = "Halo2-IPA";

/// Identificador canônico do sistema de prova Halo2-KZG (BN256 SHPLONK).
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Alias legado do identificador Halo2-KZG.
pub const LEGACY_HALO2_KZG_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Prova ZKML opcional (certeza matemática forte, overhead elevado).
/// Utilizada seletivamente em rotas críticas de verificação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
mod risc0_stark {
    use arkhe_core::Digest32;
    use risc0_zkvm::{Digest as Risc0Digest, Receipt};
    use serde::{Deserialize, Serialize};

    use super::{ZkmlBackend, ZkmlError, ZkmlProof, RISC0_PROOF_SYSTEM};

    /// Versão canônica do envelope RISC0-STARK.
    pub const RISC0_ENVELOPE_VERSION: u8 = 2;

    const RISC0_ENVELOPE_MAGIC: &[u8; 21] = b"ARKHE-RISC0-STARK-v2:";

    fn default_risc0_envelope_version() -> u8 {
        RISC0_ENVELOPE_VERSION
    }

    /// Estrutura pública decodificada do `Receipt::journal` de um convidado RISC0 zkVM.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Risc0ZkmlJournal {
        pub model_commitment: Digest32,
        pub input_digest: Digest32,
        pub output_digest: Digest32,
    }

    /// Envelope versionado contendo `version`, `image_id` e o `risc0_zkvm::Receipt` real.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Risc0ProofEnvelope {
        #[serde(default = "default_risc0_envelope_version")]
        pub version: u8,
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

        /// Empacota um `risc0_zkvm::Receipt` real no formato de envelope v2 aceito por
        /// [`Risc0ZkmlBackend::verify`].
        pub fn encode_receipt(
            image_id: Digest32,
            model_commitment: Digest32,
            receipt: &Receipt,
        ) -> Result<ZkmlProof, ZkmlError> {
            let envelope = Risc0ProofEnvelope {
                version: RISC0_ENVELOPE_VERSION,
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

            if envelope.version != RISC0_ENVELOPE_VERSION {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "versão de envelope RISC0-STARK não suportada: {} (esperada {RISC0_ENVELOPE_VERSION})",
                        envelope.version
                    ),
                });
            }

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
pub use risc0_stark::{
    Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal, RISC0_ENVELOPE_VERSION,
};

/// Verificador ZKML fail-closed que delega para um [`ZkmlBackend`] explicitamente configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador estritamente fail-closed ([`FailClosedZkmlBackend`]).
    ///
    /// Nenhum backend criptográfico é habilitado sem uma lista de permissões explícita
    /// de `image_id`s ou um [`ZkmlBackend`] auditado explicitamente configurado.
    pub fn new() -> Self {
        Self::fail_closed()
    }

    /// Cria um verificador estritamente fail-closed respaldado por [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador respaldado pelo backend real RISC0-STARK
    /// com lista de permissões obrigatória de `image_id`s.
    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    pub fn risc0_stark(allowed_image_ids: Vec<Digest32>) -> Self {
        Self::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids))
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

    #[test]
    fn halo2_kzg_payloads_always_fail_closed() {
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let mut legacy_payload = b"ARKHE-HALO2-v1".to_vec();
        legacy_payload.extend_from_slice(&[0xAA; 64]);
        let legacy_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: legacy_payload,
        };

        let mut v2_payload = b"ARKHE-HALO2-KZG-v2".to_vec();
        v2_payload.extend_from_slice(&[0xBB; 64]);
        let v2_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: v2_payload,
        };

        let verifier = ZkmlVerifier::new();
        assert_eq!(
            verifier.verify(&legacy_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );
        assert_eq!(
            verifier.verify(&v2_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn risc0_backend_rejects_forged_blake3_fake_receipt_groth16_wrong_version_and_untrusted_image_id(
    ) {
        use risc0_zkvm::sha::Digestible;
        use risc0_zkvm::{
            Digest as Risc0Digest, FakeReceipt, Groth16Receipt, Groth16ReceiptVerifierParameters,
            InnerReceipt, Journal, Receipt, ReceiptClaim,
        };

        assert_eq!(RISC0_ENVELOPE_VERSION, 2);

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

        // 2b. Envelope v2 com campo `version` != 2 deve ser rejeitado fail-closed.
        let bad_ver_envelope = Risc0ProofEnvelope {
            version: 1,
            image_id,
            receipt: fake_receipt,
        };
        let mut bad_ver_bytes = b"ARKHE-RISC0-STARK-v2:".to_vec();
        bad_ver_bytes.extend_from_slice(&serde_json::to_vec(&bad_ver_envelope).unwrap());
        let bad_ver_proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: bad_ver_bytes,
        };
        assert!(matches!(
            verifier.verify(&bad_ver_proof, &in_d, &out_d),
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

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn risc0_verifier_rejects_halo2_kzg_and_unknown_proof_systems_fail_closed() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let risc0_verifier = ZkmlVerifier::risc0_stark(vec![image_id]);

        let halo2_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: b"ARKHE-HALO2-KZG-v2forged".to_vec(),
        };
        assert_eq!(
            risc0_verifier.verify(&halo2_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );

        let unknown = ZkmlProof {
            proof_system: "Unknown-ZKP".into(),
            model_commitment: model,
            proof_bytes: vec![1, 2, 3],
        };
        assert_eq!(
            risc0_verifier.verify(&unknown, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Unknown-ZKP".into(),
            })
        );
    }

    #[test]
    fn zkml_proof_and_envelope_reject_unknown_fields_fail_closed() {
        let proof = ZkmlProof {
            proof_system: HALO2_IPA_PROOF_SYSTEM.into(),
            model_commitment: Digest32::ZERO,
            proof_bytes: vec![1, 2, 3],
        };
        let mut proof_val = serde_json::to_value(&proof).expect("serialize ZkmlProof");
        assert_eq!(
            serde_json::from_value::<ZkmlProof>(proof_val.clone()).expect("roundtrip ZkmlProof"),
            proof
        );
        proof_val
            .as_object_mut()
            .expect("json object")
            .insert("unknown_extra_field".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<ZkmlProof>(proof_val).is_err());

        #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
        {
            use risc0_zkvm::{
                Digest as Risc0Digest, FakeReceipt, InnerReceipt, Receipt, ReceiptClaim,
            };

            let journal = Risc0ZkmlJournal {
                model_commitment: Digest32::ZERO,
                input_digest: Digest32::ZERO,
                output_digest: Digest32::ZERO,
            };
            let mut journal_val =
                serde_json::to_value(&journal).expect("serialize Risc0ZkmlJournal");
            assert_eq!(
                serde_json::from_value::<Risc0ZkmlJournal>(journal_val.clone())
                    .expect("roundtrip Risc0ZkmlJournal"),
                journal
            );
            journal_val
                .as_object_mut()
                .expect("json object")
                .insert("unknown_extra_field".into(), serde_json::json!(1));
            assert!(serde_json::from_value::<Risc0ZkmlJournal>(journal_val).is_err());

            let image_id = Digest32::ZERO;
            let claim = ReceiptClaim::ok(Risc0Digest::from_bytes(*image_id.as_bytes()), vec![]);
            let envelope = Risc0ProofEnvelope {
                version: RISC0_ENVELOPE_VERSION,
                image_id,
                receipt: Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), vec![]),
            };
            let mut env_val =
                serde_json::to_value(&envelope).expect("serialize Risc0ProofEnvelope");
            assert!(serde_json::from_value::<Risc0ProofEnvelope>(env_val.clone()).is_ok());
            env_val
                .as_object_mut()
                .expect("json object")
                .insert("unknown_extra_field".into(), serde_json::json!("bad"));
            assert!(serde_json::from_value::<Risc0ProofEnvelope>(env_val).is_err());
        }
    }
}
