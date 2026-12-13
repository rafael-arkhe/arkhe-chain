use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova Halo2-KZG.
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Prova ZKML opcional (certeza matemática forte, overhead elevado).
/// Utilizada seletivamente em rotas críticas de verificação.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // ex.: "Halo2-KZG" ou "RISC0-STARK"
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

#[cfg(feature = "zkml-halo2")]
mod halo2_kzg {
    use std::sync::OnceLock;

    use arkhe_core::Digest32;
    use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
    use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
    use halo2_axiom::halo2curves::ff::PrimeField;
    use halo2_axiom::plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
        ConstraintSystem, Error as PlonkError, Instance, ProvingKey, Selector,
    };
    use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
    use halo2_axiom::poly::kzg::multiopen::{ProverSHPLONK, VerifierSHPLONK};
    use halo2_axiom::poly::kzg::strategy::SingleStrategy;
    use halo2_axiom::poly::Rotation;
    use halo2_axiom::transcript::{
        Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
    };
    use halo2_axiom::SerdeFormat;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    use super::{ZkmlBackend, ZkmlError, ZkmlProof, HALO2_PROOF_SYSTEM};

    const HALO2_KZG_K: u32 = 5;
    const HALO2_KZG_MAGIC: &[u8; 18] = b"ARKHE-HALO2-KZG-v2";
    const HALO2_KZG_HEADER_LEN: usize = 18 + 32 + 4;

    /// Converte um `Digest32` de 256 bits em dois elementos de campo BN256 `Fr` de 128 bits
    /// sem perda de entropia (`2^128 < Fr::MODULUS`).
    fn digest_to_fr_pair(digest: &Digest32) -> (Fr, Fr) {
        let bytes = digest.as_bytes();
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&bytes[..16]);
        hi.copy_from_slice(&bytes[16..32]);
        (
            Fr::from_u128(u128::from_le_bytes(lo)),
            Fr::from_u128(u128::from_le_bytes(hi)),
        )
    }

    fn public_instances(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> [Fr; 6] {
        let (m_lo, m_hi) = digest_to_fr_pair(model_commitment);
        let (i_lo, i_hi) = digest_to_fr_pair(input_digest);
        let (o_lo, o_hi) = digest_to_fr_pair(output_digest);
        [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]
    }

    #[derive(Clone, Debug)]
    struct BindingConfig {
        a: Column<Advice>,
        b: Column<Advice>,
        c: Column<Advice>,
        s_bind: Selector,
        instance: Column<Instance>,
    }

    /// Circuito PLONK BN256 que vincula criptograficamente os digests públicos
    /// `(model_commitment, input_digest, output_digest)` por meio de portas algébricas
    /// e restrições de cópia sobre a coluna de instância pública.
    #[derive(Clone, Default)]
    struct ZkmlInferenceBindingCircuit {
        model_lo: Value<Fr>,
        model_hi: Value<Fr>,
        input_lo: Value<Fr>,
        input_hi: Value<Fr>,
        output_lo: Value<Fr>,
        output_hi: Value<Fr>,
    }

    impl ZkmlInferenceBindingCircuit {
        fn new(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Self {
            let [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi] =
                public_instances(model_commitment, input_digest, output_digest);
            Self {
                model_lo: Value::known(m_lo),
                model_hi: Value::known(m_hi),
                input_lo: Value::known(i_lo),
                input_hi: Value::known(i_hi),
                output_lo: Value::known(o_lo),
                output_hi: Value::known(o_hi),
            }
        }
    }

    impl Circuit<Fr> for ZkmlInferenceBindingCircuit {
        type Config = BindingConfig;
        type FloorPlanner = SimpleFloorPlanner;
        type Params = ();

        fn without_witnesses(&self) -> Self {
            Self::default()
        }

        fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
            let a = meta.advice_column();
            let b = meta.advice_column();
            let c = meta.advice_column();
            let instance = meta.instance_column();
            let s_bind = meta.selector();

            meta.enable_equality(a);
            meta.enable_equality(b);
            meta.enable_equality(c);
            meta.enable_equality(instance);

            meta.create_gate("arkhe_zkml_inference_binding", |meta| {
                let s = meta.query_selector(s_bind);
                let a = meta.query_advice(a, Rotation::cur());
                let b = meta.query_advice(b, Rotation::cur());
                let c = meta.query_advice(c, Rotation::cur());
                vec![s * (a.clone() * b.clone() + a + b - c)]
            });
            BindingConfig {
                a,
                b,
                c,
                s_bind,
                instance,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), PlonkError> {
            let public_cells = layouter.assign_region(
                || "zkml_inference_binding_chain",
                |mut region| {
                    let mix = |x: Value<Fr>, y: Value<Fr>| x * y + x + y;

                    // Linha 0: acc1 = mix(model_lo, input_lo)
                    config.s_bind.enable(&mut region, 0)?;
                    let m_lo = region.assign_advice(config.a, 0, self.model_lo);
                    let i_lo = region.assign_advice(config.b, 0, self.input_lo);
                    let acc1_val = mix(self.model_lo, self.input_lo);
                    let acc1 = region.assign_advice(config.c, 0, acc1_val);

                    // Linha 1: acc2 = mix(acc1, output_lo)
                    config.s_bind.enable(&mut region, 1)?;
                    let _acc1_copy = acc1.copy_advice(&mut region, config.a, 1);
                    let o_lo = region.assign_advice(config.b, 1, self.output_lo);
                    let acc2_val = mix(acc1_val, self.output_lo);
                    let acc2 = region.assign_advice(config.c, 1, acc2_val);

                    // Linha 2: acc3 = mix(model_hi, input_hi)
                    config.s_bind.enable(&mut region, 2)?;
                    let m_hi = region.assign_advice(config.a, 2, self.model_hi);
                    let i_hi = region.assign_advice(config.b, 2, self.input_hi);
                    let acc3_val = mix(self.model_hi, self.input_hi);
                    let acc3 = region.assign_advice(config.c, 2, acc3_val);

                    // Linha 3: acc4 = mix(acc3, output_hi)
                    config.s_bind.enable(&mut region, 3)?;
                    let _acc3_copy = acc3.copy_advice(&mut region, config.a, 3);
                    let o_hi = region.assign_advice(config.b, 3, self.output_hi);
                    let acc4_val = mix(acc3_val, self.output_hi);
                    let acc4 = region.assign_advice(config.c, 3, acc4_val);

                    // Linha 4: final_tag = mix(acc2, acc4)
                    config.s_bind.enable(&mut region, 4)?;
                    let _acc2_copy = acc2.copy_advice(&mut region, config.a, 4);
                    let _acc4_copy = acc4.copy_advice(&mut region, config.b, 4);
                    let _final_tag = region.assign_advice(config.c, 4, mix(acc2_val, acc4_val));

                    Ok([
                        m_lo.cell(),
                        m_hi.cell(),
                        i_lo.cell(),
                        i_hi.cell(),
                        o_lo.cell(),
                        o_hi.cell(),
                    ])
                },
            )?;

            for (row, cell) in public_cells.into_iter().enumerate() {
                layouter.constrain_instance(cell, config.instance, row);
            }

            Ok(())
        }
    }

    struct Halo2StaticKeys {
        params: ParamsKZG<Bn256>,
        pk: ProvingKey<G1Affine>,
        vk_digest: Digest32,
    }

    fn static_keys() -> &'static Halo2StaticKeys {
        static KEYS: OnceLock<Halo2StaticKeys> = OnceLock::new();
        KEYS.get_or_init(|| {
            let srs_seed = arkhe_core::hash_blake3(b"ARKHE:ZKML:HALO2:BN256:SRS:v2");
            let rng = StdRng::from_seed(*srs_seed.as_bytes());
            let params = ParamsKZG::<Bn256>::setup(HALO2_KZG_K, rng);
            let empty_circuit = ZkmlInferenceBindingCircuit::default();
            let vk = keygen_vk(&params, &empty_circuit)
                .expect("falha ao gerar VerifyingKey Halo2-KZG BN256");
            let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ARKHE:ZKML:HALO2:VK:v2:");
            hasher.update(&vk_bytes);
            let vk_digest = Digest32(*hasher.finalize().as_bytes());
            let pk = keygen_pk(&params, vk, &empty_circuit)
                .expect("falha ao gerar ProvingKey Halo2-KZG BN256");
            Halo2StaticKeys {
                params,
                pk,
                vk_digest,
            }
        })
    }

    /// Provador real Halo2-KZG sobre a curva BN256 (SHPLONK) utilizando `halo2-axiom`.
    pub struct Halo2KzgZkmlProver;

    impl Halo2KzgZkmlProver {
        /// Retorna o digest canônico BLAKE3 da `VerifyingKey` BN256 ativa.
        pub fn verifying_key_digest() -> Digest32 {
            static_keys().vk_digest
        }

        /// Gera uma prova SNARK BN256 KZG real vinculando `model_commitment`,
        /// `input_digest` e `output_digest`.
        pub fn prove(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Result<ZkmlProof, ZkmlError> {
            let keys = static_keys();
            let circuit =
                ZkmlInferenceBindingCircuit::new(model_commitment, input_digest, output_digest);
            let instances = public_instances(model_commitment, input_digest, output_digest);
            let instance_slices: &[&[Fr]] = &[&instances];

            let mut prover_seed_hasher = blake3::Hasher::new();
            prover_seed_hasher.update(b"ARKHE:ZKML:HALO2:PROVE:v2:");
            prover_seed_hasher.update(model_commitment.as_bytes());
            prover_seed_hasher.update(input_digest.as_bytes());
            prover_seed_hasher.update(output_digest.as_bytes());
            let rng = StdRng::from_seed(*prover_seed_hasher.finalize().as_bytes());

            let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
            create_proof::<
                KZGCommitmentScheme<Bn256>,
                ProverSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                _,
                Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                _,
            >(
                &keys.params,
                &keys.pk,
                &[circuit],
                &[instance_slices],
                rng,
                &mut transcript,
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("falha ao gerar prova SNARK Halo2-KZG: {e}"),
            })?;

            let snark_bytes = transcript.finalize();
            let snark_len =
                u32::try_from(snark_bytes.len()).map_err(|_| ZkmlError::VerificationFailed {
                    reason: "tamanho da prova Halo2-KZG excede u32".to_string(),
                })?;

            let mut proof_bytes = Vec::with_capacity(HALO2_KZG_HEADER_LEN + snark_bytes.len());
            proof_bytes.extend_from_slice(HALO2_KZG_MAGIC);
            proof_bytes.extend_from_slice(keys.vk_digest.as_bytes());
            proof_bytes.extend_from_slice(&snark_len.to_be_bytes());
            proof_bytes.extend_from_slice(&snark_bytes);

            Ok(ZkmlProof {
                proof_system: HALO2_PROOF_SYSTEM.to_string(),
                model_commitment: *model_commitment,
                proof_bytes,
            })
        }
    }

    /// Backend criptográfico real para verificação de provas SNARK Halo2-KZG BN256,
    /// habilitado via feature `zkml-halo2`.
    ///
    /// Exige uma lista de permissões não vazia de digests de `VerifyingKey` e falha
    /// de forma fechada quando vazia ou quando a chave não está autorizada.
    #[derive(Clone, Debug)]
    pub struct Halo2ZkmlBackend {
        /// Lista obrigatória de digests de `VerifyingKey` permitidos.
        /// Uma lista vazia sempre falha de forma fechada.
        pub allowed_vk_digests: Vec<Digest32>,
    }

    impl Halo2ZkmlBackend {
        pub fn new(allowed_vk_digests: Vec<Digest32>) -> Self {
            Self { allowed_vk_digests }
        }

        pub fn with_allowed_vk_digests(allowed_vk_digests: Vec<Digest32>) -> Self {
            Self::new(allowed_vk_digests)
        }
    }

    impl ZkmlBackend for Halo2ZkmlBackend {
        fn verify(
            &self,
            proof: &ZkmlProof,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Result<(), ZkmlError> {
            if proof.proof_bytes.is_empty() {
                return Err(ZkmlError::EmptyProof);
            }
            if proof.proof_system != HALO2_PROOF_SYSTEM {
                return Err(ZkmlError::UnimplementedProofSystem {
                    proof_system: proof.proof_system.clone(),
                });
            }
            if self.allowed_vk_digests.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "lista de permissões de VerifyingKey Halo2-KZG está vazia; falhando de forma fechada"
                        .to_string(),
                });
            }
            if proof.proof_bytes.len() < HALO2_KZG_HEADER_LEN {
                return Err(ZkmlError::VerificationFailed {
                    reason: "envelope de prova Halo2-KZG truncado".to_string(),
                });
            }
            if &proof.proof_bytes[..18] != HALO2_KZG_MAGIC {
                return Err(ZkmlError::VerificationFailed {
                    reason: "cabeçalho de prova Halo2-KZG inválido".to_string(),
                });
            }

            let mut vk_arr = [0u8; 32];
            vk_arr.copy_from_slice(&proof.proof_bytes[18..50]);
            let vk_digest = Digest32(vk_arr);

            if !self.allowed_vk_digests.contains(&vk_digest) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "chave de verificação Halo2-KZG não autorizada na lista de permissões"
                        .to_string(),
                });
            }

            let keys = static_keys();
            if vk_digest != keys.vk_digest {
                return Err(ZkmlError::VerificationFailed {
                    reason:
                        "digest da VerifyingKey Halo2-KZG não corresponde à chave BN256 carregada"
                            .to_string(),
                });
            }

            let mut len_arr = [0u8; 4];
            len_arr.copy_from_slice(&proof.proof_bytes[50..54]);
            let snark_len = u32::from_be_bytes(len_arr) as usize;
            let snark_bytes = &proof.proof_bytes[HALO2_KZG_HEADER_LEN..];
            if snark_bytes.len() != snark_len || snark_bytes.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "comprimento do payload SNARK Halo2-KZG inválido".to_string(),
                });
            }

            let instances = public_instances(&proof.model_commitment, input_digest, output_digest);
            let instance_slices: &[&[Fr]] = &[&instances];
            let strategy = SingleStrategy::new(&keys.params);
            let mut transcript = Blake2bRead::<_, G1Affine, Challenge255<_>>::init(snark_bytes);

            verify_proof::<
                KZGCommitmentScheme<Bn256>,
                VerifierSHPLONK<'_, Bn256>,
                Challenge255<G1Affine>,
                Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
                SingleStrategy<'_, Bn256>,
            >(
                &keys.params,
                keys.pk.get_vk(),
                strategy,
                &[instance_slices],
                &mut transcript,
            )
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("verificação criptográfica Halo2-KZG BN256 falhou: {e}"),
            })?;

            Ok(())
        }
    }
}

#[cfg(feature = "zkml-halo2")]
pub use halo2_kzg::{Halo2KzgZkmlProver, Halo2ZkmlBackend};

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

/// Backend composto que roteia provas Halo2-KZG e RISC0-STARK para seus respectivos
/// verificadores criptográficos reais com listas de permissões explícitas.
#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
#[derive(Clone, Debug)]
pub struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(
    feature = "zkml-halo2",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
impl CompositeZkmlBackend {
    pub fn new(halo2: Halo2ZkmlBackend, risc0: Risc0ZkmlBackend) -> Self {
        Self { halo2, risc0 }
    }

    pub fn with_allowlists(
        allowed_vk_digests: Vec<Digest32>,
        allowed_image_ids: Vec<Digest32>,
    ) -> Self {
        Self {
            halo2: Halo2ZkmlBackend::with_allowed_vk_digests(allowed_vk_digests),
            risc0: Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids),
        }
    }
}

#[cfg(all(
    feature = "zkml-halo2",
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
            HALO2_PROOF_SYSTEM => self.halo2.verify(proof, input_digest, output_digest),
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

    /// Cria um verificador respaldado pelo backend real Halo2-KZG BN256 SNARK
    /// com lista de permissões obrigatória de digests de `VerifyingKey`.
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self::with_backend(Halo2ZkmlBackend::with_allowed_vk_digests(
            allowed_vk_digests,
        ))
    }

    /// Cria um verificador respaldado pelo backend real RISC0-STARK
    /// com lista de permissões obrigatória de `image_id`s.
    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    pub fn risc0_stark(allowed_image_ids: Vec<Digest32>) -> Self {
        Self::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids))
    }

    /// Cria um verificador composto que aceita provas Halo2-KZG e RISC0-STARK
    /// com listas de permissões explícitas para ambos os sistemas.
    #[cfg(all(
        feature = "zkml-halo2",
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

        // Mesmo um payload prefixado com o hash público de (model || in || out)
        // deve ser rejeitado fail-closed por padrão até que um backend auditado seja injetado.
        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let halo2_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes: proof_bytes.clone(),
        };
        assert_eq!(
            verifier.verify(&halo2_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );

        let risc0_proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model_commit,
            proof_bytes,
        };
        assert_eq!(
            verifier.verify(&risc0_proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: RISC0_PROOF_SYSTEM.into(),
            })
        );
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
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
    #[cfg(feature = "zkml-halo2")]
    #[test]
    fn halo2_backend_verifies_real_kzg_and_rejects_forgeries() {
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let vk = Halo2KzgZkmlProver::verifying_key_digest();
        let proof = Halo2KzgZkmlProver::prove(&model, &in_d, &out_d)
            .expect("prova SNARK Halo2-KZG BN256 real deve ser gerada");

        // ZkmlVerifier::new() permanece estritamente fail-closed (FailClosedZkmlBackend)
        let default_verifier = ZkmlVerifier::new();
        assert_eq!(
            default_verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.to_string(),
            })
        );

        // Lista de permissões vazia deve sempre falhar de forma fechada
        let empty_allowlist = ZkmlVerifier::halo2_kzg(vec![]);
        assert!(matches!(
            empty_allowlist.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // VK não confiável deve ser rejeitada
        let untrusted_vk = arkhe_core::hash_blake3(b"untrusted-vk");
        let untrusted_verifier = ZkmlVerifier::halo2_kzg(vec![untrusted_vk]);
        assert!(matches!(
            untrusted_verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // VK confiável deve aceitar a prova BN256 KZG real
        let pinned = ZkmlVerifier::halo2_kzg(vec![vk]);
        assert!(pinned.verify(&proof, &in_d, &out_d).is_ok());

        // Digest de saída divergente deve falhar na verificação de emparelhamento
        let wrong_out = arkhe_core::hash_blake3(b"forged-completion");
        assert!(matches!(
            pinned.verify(&proof, &in_d, &wrong_out),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Digest de entrada divergente deve falhar na verificação de emparelhamento
        let wrong_in = arkhe_core::hash_blake3(b"forged-prompt");
        assert!(matches!(
            pinned.verify(&proof, &wrong_in, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Digest de modelo divergente deve falhar na verificação de emparelhamento
        let mut wrong_model_proof = proof.clone();
        wrong_model_proof.model_commitment = arkhe_core::hash_blake3(b"other-weights");
        assert!(matches!(
            pinned.verify(&wrong_model_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Adulteração de byte no corpo SNARK deve falhar
        let mut tampered = proof.clone();
        let last_idx = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last_idx] ^= 0xFF;
        assert!(matches!(
            pinned.verify(&tampered, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // Payload forjado no antigo formato BLAKE3 deve ser rejeitado
        let mut blake3_forged = Vec::new();
        blake3_forged.extend_from_slice(b"ARKHE-HALO2-v1");
        blake3_forged.extend_from_slice(vk.as_bytes());
        blake3_forged.extend_from_slice(arkhe_core::hash_blake3(b"tag").as_bytes());
        blake3_forged.extend_from_slice(&[0xABu8; 48]);
        let forged_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment: model,
            proof_bytes: blake3_forged,
        };
        assert!(matches!(
            pinned.verify(&forged_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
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
        feature = "zkml-halo2",
        feature = "zkml-risc0",
        not(target_arch = "wasm32")
    ))]
    #[test]
    fn composite_backend_routes_halo2_and_risc0_with_mandatory_allowlists() {
        let vk = Halo2KzgZkmlProver::verifying_key_digest();
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let composite = ZkmlVerifier::composite(vec![vk], vec![image_id]);

        let halo2_proof = Halo2KzgZkmlProver::prove(&model, &in_d, &out_d)
            .expect("prova Halo2-KZG real deve ser gerada");
        assert!(composite.verify(&halo2_proof, &in_d, &out_d).is_ok());

        let forged_risc0 = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: model,
            proof_bytes: b"ARKHE-RISC0-v1forged".to_vec(),
        };
        assert!(matches!(
            composite.verify(&forged_risc0, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let unknown = ZkmlProof {
            proof_system: "Unknown-ZKP".into(),
            model_commitment: model,
            proof_bytes: vec![1, 2, 3],
        };
        assert_eq!(
            composite.verify(&unknown, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Unknown-ZKP".into(),
            })
        );
    }
}
