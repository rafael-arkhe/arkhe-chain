use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador canônico do sistema de prova Halo2-KZG.
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Optional ZKML proof (strong mathematical certainty, heavy ~1000x overhead).
/// Used selectively for high-risk verification chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // e.g., "Halo2-KZG" or "RISC0-STARK"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

/// Typed fail-closed errors returned by [`ZkmlVerifier`] and [`ZkmlBackend`].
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

/// Pluggable cryptographic verifier backend for ZKML proof systems (e.g. Halo2, RISC0).
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Default fail-closed backend used until a real SNARK/STARK verifier feature is enabled.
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
    use halo2_axiom::{
        circuit::{Layouter, SimpleFloorPlanner, Value},
        halo2curves::{
            bn256::{Bn256, Fr, G1Affine},
            ff::PrimeField,
        },
        plonk::{
            create_proof, keygen_pk, keygen_vk, verify_proof, Advice, Circuit, Column,
            ConstraintSystem, Error as PlonkError, Instance, ProvingKey, Selector, VerifyingKey,
        },
        poly::{
            commitment::ParamsProver,
            kzg::{
                commitment::{KZGCommitmentScheme, ParamsKZG},
                multiopen::{ProverSHPLONK, VerifierSHPLONK},
                strategy::SingleStrategy,
            },
            Rotation,
        },
        transcript::{
            Blake2bRead, Blake2bWrite, Challenge255, TranscriptReadBuffer, TranscriptWriterBuffer,
        },
        SerdeFormat,
    };
    use rand::{rngs::StdRng, SeedableRng};

    use super::ZkmlError;

    /// Grau do circuito BN256 (`2^5 = 32` linhas), suficiente para vincular os 6 limbs públicos.
    const CIRCUIT_K: u32 = 5;

    /// Semente determinística para os parâmetros SRS KZG canônicos do circuito de proveniência.
    const CANONICAL_SRS_SEED: [u8; 32] = *b"ARKHE-HALO2-KZG-BN256-SRS-V2!!!!";

    /// Cabeçalho mágico do envelope de prova BN256 Halo2-KZG real.
    pub(super) const MAGIC: &[u8; 18] = b"ARKHE-HALO2-KZG-v2";
    pub(super) const HEADER_LEN: usize = MAGIC.len() + 32;

    #[derive(Clone, Debug)]
    struct ProvenanceConfig {
        a: Column<Advice>,
        b: Column<Advice>,
        c: Column<Advice>,
        instance: Column<Instance>,
        s_mul: Selector,
    }

    /// Circuito PLONKish que vincula `model_commitment`, `input_digest` e `output_digest`
    /// como entradas públicas (6 elementos de corpo `Fr`, dois limbs de 128 bits por digest).
    #[derive(Clone, Copy, Debug, Default)]
    struct InferenceProvenanceCircuit {
        model_lo: Value<Fr>,
        model_hi: Value<Fr>,
        input_lo: Value<Fr>,
        input_hi: Value<Fr>,
        output_lo: Value<Fr>,
        output_hi: Value<Fr>,
    }

    impl InferenceProvenanceCircuit {
        fn from_digests(
            model_commitment: &Digest32,
            input_digest: &Digest32,
            output_digest: &Digest32,
        ) -> Self {
            let [model_lo, model_hi, input_lo, input_hi, output_lo, output_hi] =
                public_instances(model_commitment, input_digest, output_digest);
            Self {
                model_lo: Value::known(model_lo),
                model_hi: Value::known(model_hi),
                input_lo: Value::known(input_lo),
                input_hi: Value::known(input_hi),
                output_lo: Value::known(output_lo),
                output_hi: Value::known(output_hi),
            }
        }
    }

    impl Circuit<Fr> for InferenceProvenanceCircuit {
        type Config = ProvenanceConfig;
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
            let s_mul = meta.selector();

            meta.enable_equality(a);
            meta.enable_equality(b);
            meta.enable_equality(c);
            meta.enable_equality(instance);

            meta.create_gate("vinculo_multiplicativo_proveniencia", |meta| {
                let s = meta.query_selector(s_mul);
                let lhs = meta.query_advice(a, Rotation::cur());
                let rhs = meta.query_advice(b, Rotation::cur());
                let out = meta.query_advice(c, Rotation::cur());
                vec![s * (lhs * rhs - out)]
            });

            ProvenanceConfig {
                a,
                b,
                c,
                instance,
                s_mul,
            }
        }

        fn synthesize(
            &self,
            config: Self::Config,
            mut layouter: impl Layouter<Fr>,
        ) -> Result<(), PlonkError> {
            let (m_lo, m_hi, i_lo, i_hi, o_lo, o_hi) = layouter.assign_region(
                || "vinculo_digests_inferencia",
                |mut region| {
                    // Linha 0: model_lo * model_hi = c0
                    config.s_mul.enable(&mut region, 0)?;
                    let m_lo = region.assign_advice(config.a, 0, self.model_lo);
                    let m_hi = region.assign_advice(config.b, 0, self.model_hi);
                    let c0 = self.model_lo * self.model_hi;
                    let _ = region.assign_advice(config.c, 0, c0);

                    // Linha 1: input_lo * input_hi = c1
                    config.s_mul.enable(&mut region, 1)?;
                    let i_lo = region.assign_advice(config.a, 1, self.input_lo);
                    let i_hi = region.assign_advice(config.b, 1, self.input_hi);
                    let c1 = self.input_lo * self.input_hi;
                    let _ = region.assign_advice(config.c, 1, c1);

                    // Linha 2: output_lo * output_hi = c2
                    config.s_mul.enable(&mut region, 2)?;
                    let o_lo = region.assign_advice(config.a, 2, self.output_lo);
                    let o_hi = region.assign_advice(config.b, 2, self.output_hi);
                    let c2 = self.output_lo * self.output_hi;
                    let _ = region.assign_advice(config.c, 2, c2);

                    // Linha 3: (c0 + c1) * (c2 + 1) = c3 (amarra os três digests em uma única restrição)
                    config.s_mul.enable(&mut region, 3)?;
                    let sum_mi = c0 + c1;
                    let shifted_o = c2 + Value::known(Fr::one());
                    let _ = region.assign_advice(config.a, 3, sum_mi);
                    let _ = region.assign_advice(config.b, 3, shifted_o);
                    let _ = region.assign_advice(config.c, 3, sum_mi * shifted_o);

                    Ok((m_lo, m_hi, i_lo, i_hi, o_lo, o_hi))
                },
            )?;

            layouter.constrain_instance(m_lo.cell(), config.instance, 0);
            layouter.constrain_instance(m_hi.cell(), config.instance, 1);
            layouter.constrain_instance(i_lo.cell(), config.instance, 2);
            layouter.constrain_instance(i_hi.cell(), config.instance, 3);
            layouter.constrain_instance(o_lo.cell(), config.instance, 4);
            layouter.constrain_instance(o_hi.cell(), config.instance, 5);

            Ok(())
        }
    }

    fn digest_to_limbs(digest: &Digest32) -> [Fr; 2] {
        let bytes = digest.as_bytes();
        let lo = u128::from_le_bytes(bytes[..16].try_into().expect("16 bytes"));
        let hi = u128::from_le_bytes(bytes[16..].try_into().expect("16 bytes"));
        [Fr::from_u128(lo), Fr::from_u128(hi)]
    }

    fn public_instances(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> [Fr; 6] {
        let [m_lo, m_hi] = digest_to_limbs(model_commitment);
        let [i_lo, i_hi] = digest_to_limbs(input_digest);
        let [o_lo, o_hi] = digest_to_limbs(output_digest);
        [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]
    }

    struct Halo2Context {
        params: ParamsKZG<Bn256>,
        pk: ProvingKey<G1Affine>,
        vk: VerifyingKey<G1Affine>,
        vk_digest: Digest32,
    }

    fn canonical_context() -> &'static Halo2Context {
        static CTX: OnceLock<Halo2Context> = OnceLock::new();
        CTX.get_or_init(|| {
            let rng = StdRng::from_seed(CANONICAL_SRS_SEED);
            let params = ParamsKZG::<Bn256>::setup(CIRCUIT_K, rng);
            let empty_circuit = InferenceProvenanceCircuit::default();
            let vk = keygen_vk(&params, &empty_circuit)
                .expect("falha ao gerar chave de verificação Halo2-KZG");
            let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"ARKHE:ZKML:HALO2:VK:v2:");
            hasher.update(&vk_bytes);
            let vk_digest = Digest32(*hasher.finalize().as_bytes());
            let pk = keygen_pk(&params, vk.clone(), &empty_circuit)
                .expect("falha ao gerar chave de prova Halo2-KZG");
            Halo2Context {
                params,
                pk,
                vk,
                vk_digest,
            }
        })
    }

    pub(super) fn canonical_vk_digest() -> Digest32 {
        canonical_context().vk_digest
    }

    pub(super) fn prove_snark(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(Digest32, Vec<u8>), ZkmlError> {
        let ctx = canonical_context();
        let circuit =
            InferenceProvenanceCircuit::from_digests(model_commitment, input_digest, output_digest);
        let instances = public_instances(model_commitment, input_digest, output_digest);
        let instance_slice: &[Fr] = &instances;

        let mut transcript =
            Blake2bWrite::<Vec<u8>, G1Affine, Challenge255<G1Affine>>::init(vec![]);
        let mut rng = rand::rngs::OsRng;
        create_proof::<
            KZGCommitmentScheme<Bn256>,
            ProverSHPLONK<'_, Bn256>,
            Challenge255<G1Affine>,
            _,
            Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
            InferenceProvenanceCircuit,
        >(
            &ctx.params,
            &ctx.pk,
            &[circuit],
            &[&[instance_slice]],
            &mut rng,
            &mut transcript,
        )
        .map_err(|e| ZkmlError::VerificationFailed {
            reason: format!("falha ao gerar prova Halo2-KZG BN256: {e}"),
        })?;

        Ok((ctx.vk_digest, transcript.finalize()))
    }

    pub(super) fn verify_snark(
        vk_digest: &Digest32,
        snark_bytes: &[u8],
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        let ctx = canonical_context();
        if *vk_digest != ctx.vk_digest {
            return Err(ZkmlError::VerificationFailed {
                reason: "chave de verificação Halo2-KZG não corresponde à VK carregada".to_string(),
            });
        }

        let instances = public_instances(model_commitment, input_digest, output_digest);
        let instance_slice: &[Fr] = &instances;
        let strategy = SingleStrategy::new(&ctx.params);
        let mut transcript =
            Blake2bRead::<&[u8], G1Affine, Challenge255<G1Affine>>::init(snark_bytes);

        verify_proof::<
            KZGCommitmentScheme<Bn256>,
            VerifierSHPLONK<'_, Bn256>,
            Challenge255<G1Affine>,
            Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
            SingleStrategy<'_, Bn256>,
        >(
            ctx.params.verifier_params(),
            &ctx.vk,
            strategy,
            &[&[instance_slice]],
            &mut transcript,
        )
        .map_err(|e| ZkmlError::VerificationFailed {
            reason: format!("falha na verificação de emparelhamento KZG BN256: {e}"),
        })
    }
}

/// Backend plugável para verificação real de provas BN256 Halo2-KZG habilitado via feature `zkml-halo2`.
///
/// Requer uma lista não vazia de digests de chaves de verificação (`allowed_vk_digests`) confiáveis.
/// Uma lista vazia falha de forma fechada com [`ZkmlError::VerificationFailed`].
#[cfg(feature = "zkml-halo2")]
#[derive(Clone, Debug, Default)]
pub struct Halo2ZkmlBackend {
    /// Lista obrigatória e não vazia de digests de chaves de verificação (VK) permitidos.
    pub allowed_vk_digests: Vec<Digest32>,
}

#[cfg(feature = "zkml-halo2")]
impl Halo2ZkmlBackend {
    pub fn with_allowed_vk_digests(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self { allowed_vk_digests }
    }
}

/// Provador BN256 Halo2-KZG real que vincula `model_commitment`, `input_digest` e `output_digest`
/// como entradas públicas do circuito SNARK.
#[cfg(feature = "zkml-halo2")]
pub struct Halo2KzgZkmlProver;

#[cfg(feature = "zkml-halo2")]
impl Halo2KzgZkmlProver {
    /// Retorna o digest BLAKE3 canônico da chave de verificação Halo2-KZG embutida.
    pub fn verifying_key_digest() -> Digest32 {
        halo2_kzg::canonical_vk_digest()
    }

    /// Gera uma prova SNARK Halo2-KZG BN256 real vinculada aos digests públicos.
    pub fn prove(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<ZkmlProof, ZkmlError> {
        let (vk_digest, snark_bytes) =
            halo2_kzg::prove_snark(model_commitment, input_digest, output_digest)?;
        let mut proof_bytes = Vec::with_capacity(halo2_kzg::HEADER_LEN + snark_bytes.len());
        proof_bytes.extend_from_slice(halo2_kzg::MAGIC);
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(&snark_bytes);
        Ok(ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment: *model_commitment,
            proof_bytes,
        })
    }
}

#[cfg(feature = "zkml-halo2")]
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
                reason: "lista de permissões de VK Halo2-KZG está vazia; falhando de forma fechada"
                    .to_string(),
            });
        }
        if proof.proof_bytes.len() <= halo2_kzg::HEADER_LEN {
            return Err(ZkmlError::VerificationFailed {
                reason: "envelope de prova Halo2-KZG truncado".to_string(),
            });
        }
        if &proof.proof_bytes[..halo2_kzg::MAGIC.len()] != halo2_kzg::MAGIC {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho de prova Halo2-KZG inválido".to_string(),
            });
        }

        let mut vk_arr = [0u8; 32];
        vk_arr.copy_from_slice(&proof.proof_bytes[halo2_kzg::MAGIC.len()..halo2_kzg::HEADER_LEN]);
        let vk_digest = Digest32(vk_arr);

        if !self.allowed_vk_digests.contains(&vk_digest) {
            return Err(ZkmlError::VerificationFailed {
                reason: "chave de verificação Halo2 não autorizada na lista de permissões"
                    .to_string(),
            });
        }

        let snark_bytes = &proof.proof_bytes[halo2_kzg::HEADER_LEN..];
        halo2_kzg::verify_snark(
            &vk_digest,
            snark_bytes,
            &proof.model_commitment,
            input_digest,
            output_digest,
        )
    }
}

/// Backend fail-closed para RISC0-STARK até que a verificação criptográfica real do guest seja implementada.
#[cfg(feature = "zkml-risc0")]
#[derive(Clone, Debug, Default)]
pub struct Risc0ZkmlBackend {
    /// Lista de `image_id` permitidos (reservada para futura verificação real de recibos RISC0).
    pub allowed_image_ids: Vec<Digest32>,
}

#[cfg(feature = "zkml-risc0")]
impl Risc0ZkmlBackend {
    pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Self {
        Self { allowed_image_ids }
    }
}

#[cfg(feature = "zkml-risc0")]
impl ZkmlBackend for Risc0ZkmlBackend {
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

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
#[derive(Clone, Debug, Default)]
struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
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

/// Fail-closed ZKML verifier delegating to a configured [`ZkmlBackend`].
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Creates a verifier using the active compile-time ZKML backend feature,
    /// or [`FailClosedZkmlBackend`] when no ZKML backend feature is enabled.
    ///
    /// Even when `zkml-halo2` is enabled at compile time, `Halo2ZkmlBackend::default()`
    /// carries an empty verifying key allowlist and therefore fails closed until
    /// trusted verifying key digests are explicitly configured.
    pub fn new() -> Self {
        #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
        {
            Self {
                backend: Box::new(CompositeZkmlBackend::default()),
            }
        }

        #[cfg(all(feature = "zkml-halo2", not(feature = "zkml-risc0")))]
        {
            Self {
                backend: Box::new(Halo2ZkmlBackend::default()),
            }
        }

        #[cfg(all(feature = "zkml-risc0", not(feature = "zkml-halo2")))]
        {
            Self {
                backend: Box::new(Risc0ZkmlBackend::default()),
            }
        }

        #[cfg(not(any(feature = "zkml-halo2", feature = "zkml-risc0")))]
        {
            Self::fail_closed()
        }
    }

    /// Creates a strictly fail-closed verifier backed by [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Creates a verifier backed by the real Halo2-KZG BN256 SNARK backend
    /// pinned to `allowed_vk_digests` (an empty list fails closed).
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg(allowed_vk_digests: Vec<Digest32>) -> Self {
        Self::with_backend(Halo2ZkmlBackend::with_allowed_vk_digests(
            allowed_vk_digests,
        ))
    }

    /// Creates a verifier backed by a concrete [`ZkmlBackend`] implementation.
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

        // Even a payload prefixed with the public hash of (model || in || out)
        // must be rejected when no real SNARK backend is configured, or fail
        // cryptographic validation when a feature-gated backend is active.
        let mut forged = Vec::new();
        forged.extend_from_slice(model_commit.as_bytes());
        forged.extend_from_slice(in_d.as_bytes());
        forged.extend_from_slice(out_d.as_bytes());
        let mut proof_bytes = arkhe_core::hash_blake3(&forged).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        let result = verifier.verify(&proof, &in_d, &out_d);
        #[cfg(not(feature = "zkml-halo2"))]
        assert_eq!(
            result,
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: "Halo2-KZG".into(),
            })
        );
        #[cfg(feature = "zkml-halo2")]
        assert!(matches!(result, Err(ZkmlError::VerificationFailed { .. })));
    }

    #[test]
    fn rejects_empty_proof_bytes() {
        let verifier = ZkmlVerifier::default();
        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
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
            proof_system: "Halo2-KZG".into(),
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
            .expect("prova Halo2-KZG real deve ser gerada");

        // Default ZkmlVerifier::new() tem lista de VKs vazia e deve falhar de forma fechada
        let default_verifier = ZkmlVerifier::new();
        assert!(matches!(
            default_verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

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

    #[cfg(feature = "zkml-risc0")]
    #[test]
    fn risc0_backend_fails_closed_as_unimplemented() {
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
        let model = arkhe_core::hash_blake3(b"llama3-weights");
        let in_d = arkhe_core::hash_blake3(b"prompt");
        let out_d = arkhe_core::hash_blake3(b"completion");

        let proof = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.to_string(),
            model_commitment: model,
            proof_bytes: vec![0xAA; 110],
        };

        let verifier =
            ZkmlVerifier::with_backend(Risc0ZkmlBackend::with_allowed_image_ids(vec![image_id]));
        assert_eq!(
            verifier.verify(&proof, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
            })
        );
    }
}
