//! Verificação criptográfica ZKML (Halo2-KZG BN256 e RISC Zero STARK) com falha fechada.

#[cfg(feature = "zkml-halo2")]
use std::collections::BTreeMap;

use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
#[cfg(any(feature = "zkml-halo2", feature = "zkml-risc0"))]
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Identificador canônico do sistema de prova Halo2-KZG.
pub const HALO2_PROOF_SYSTEM: &str = "Halo2-KZG";

/// Identificador canônico do sistema de prova RISC0-STARK.
pub const RISC0_PROOF_SYSTEM: &str = "RISC0-STARK";

/// Versão canônica do envelope criptográfico Halo2-KZG.
#[cfg(feature = "zkml-halo2")]
pub const HALO2_ENVELOPE_VERSION: u8 = 2;

/// Limite máximo aceito para o envelope serializado de prova Halo2-KZG (1 MiB).
#[cfg(feature = "zkml-halo2")]
pub const MAX_HALO2_PROOF_BYTES: usize = 1024 * 1024;

/// Limite máximo aceito para a transcrição SNARK Halo2-KZG interna (512 KiB).
#[cfg(feature = "zkml-halo2")]
pub const MAX_HALO2_TRANSCRIPT_BYTES: usize = 512 * 1024;

/// Expoente máximo permitido para parâmetros SRS KZG BN256 (`n = 2^k`).
#[cfg(feature = "zkml-halo2")]
pub const MAX_HALO2_K: u32 = 24;

/// Versão canônica do envelope criptográfico RISC0-STARK.
#[cfg(feature = "zkml-risc0")]
pub const RISC0_ENVELOPE_VERSION: u8 = 2;

/// Limite máximo aceito para o selo serializado RISC Zero STARK (4 MiB).
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_SEAL_BYTES: usize = 4 * 1024 * 1024;

/// Limite máximo aceito para o journal público RISC Zero (16 KiB).
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_JOURNAL_BYTES: usize = 16 * 1024;

/// Limite máximo aceito para o envelope serializado RISC Zero antes da desserialização.
#[cfg(feature = "zkml-risc0")]
pub const MAX_RISC0_PROOF_BYTES: usize = MAX_RISC0_SEAL_BYTES + MAX_RISC0_JOURNAL_BYTES + 1024;

/// Prova ZKML opcional usada seletivamente para blocos de inferência de alto risco.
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

/// Interface plugável de verificação criptográfica para sistemas de prova ZKML.
pub trait ZkmlBackend: Send + Sync {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError>;
}

/// Backend padrão com falha fechada utilizado quando nenhum verificador criptográfico está configurado.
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
mod halo2_impl {
    use super::*;
    use halo2_axiom::halo2curves::bn256::{pairing, Bn256, Fr, G1Affine, G2Affine};
    use halo2_axiom::halo2curves::ff::PrimeField;
    use halo2_axiom::halo2curves::group::prime::PrimeCurveAffine;
    use halo2_axiom::halo2curves::CurveAffine;
    use halo2_axiom::plonk::{verify_proof, VerifyingKey};
    use halo2_axiom::poly::commitment::{Params, ParamsProver};
    use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG, ParamsVerifierKZG};
    use halo2_axiom::poly::kzg::multiopen::VerifierSHPLONK;
    use halo2_axiom::poly::kzg::strategy::SingleStrategy;
    use halo2_axiom::transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer};
    use halo2_axiom::SerdeFormat;

    const HALO2_SRS_DOMAIN: &[u8] = b"ARKHE:ZKML:HALO2:SRS:v1:";
    const HALO2_VK_DOMAIN: &[u8] = b"ARKHE:ZKML:HALO2:VK:v1:";

    /// Envelope serializado via `postcard` para provas SNARK Halo2-KZG BN256.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Halo2KzgProofEnvelope {
        pub version: u8,
        pub vk_digest: Digest32,
        pub srs_digest: Digest32,
        pub k: u32,
        pub proof_transcript: Vec<u8>,
    }

    /// Converte `(model_commitment, input_digest, output_digest)` de forma injetiva e canônica
    /// em 6 elementos de campo BN256 `Fr` (dois membros de 128 bits em little-endian por digest).
    pub fn halo2_public_inputs(
        model_commitment: &Digest32,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> [Fr; 6] {
        let [m_lo, m_hi] = digest_to_fr_limbs(model_commitment);
        let [i_lo, i_hi] = digest_to_fr_limbs(input_digest);
        let [o_lo, o_hi] = digest_to_fr_limbs(output_digest);
        [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]
    }

    fn digest_to_fr_limbs(digest: &Digest32) -> [Fr; 2] {
        let bytes = digest.as_bytes();
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&bytes[..16]);
        hi.copy_from_slice(&bytes[16..32]);
        [
            Fr::from_u128(u128::from_le_bytes(lo)),
            Fr::from_u128(u128::from_le_bytes(hi)),
        ]
    }

    /// Valida os compromissos SRS KZG BN256 (limites de `k`, pontos na curva, geradores não triviais
    /// e consistência de emparelhamento `e(g[1], g2) == e(g[0], s_g2)`).
    fn validate_srs(params: &ParamsKZG<Bn256>) -> Result<(), ZkmlError> {
        let k = params.k();
        if k == 0 || k > MAX_HALO2_K {
            return Err(ZkmlError::VerificationFailed {
                reason: format!("expoente SRS Halo2 fora dos limites permitidos: k={k}"),
            });
        }
        let expected_n = 1usize << k;
        let g = params.get_g();
        if g.len() != expected_n || g.len() < 2 {
            return Err(ZkmlError::VerificationFailed {
                reason: "comprimento dos compromissos G1 no SRS Halo2 inválido".to_string(),
            });
        }
        let g0 = g[0];
        let g1 = g[1];
        if !bool::from(g0.is_on_curve())
            || bool::from(g0.is_identity())
            || g0 != G1Affine::generator()
        {
            return Err(ZkmlError::VerificationFailed {
                reason: "gerador G1 inicial do SRS Halo2 inválido".to_string(),
            });
        }
        if !bool::from(g1.is_on_curve()) || bool::from(g1.is_identity()) || g1 == g0 {
            return Err(ZkmlError::VerificationFailed {
                reason: "compromisso [s]G1 do SRS Halo2 degenerado ou inválido".to_string(),
            });
        }

        let g2 = params.g2();
        let s_g2 = params.s_g2();
        if !bool::from(g2.is_on_curve())
            || bool::from(g2.is_identity())
            || g2 != G2Affine::generator()
        {
            return Err(ZkmlError::VerificationFailed {
                reason: "gerador G2 do SRS Halo2 inválido".to_string(),
            });
        }
        if !bool::from(s_g2.is_on_curve()) || bool::from(s_g2.is_identity()) || s_g2 == g2 {
            return Err(ZkmlError::VerificationFailed {
                reason: "compromisso [s]G2 do SRS Halo2 degenerado ou inválido".to_string(),
            });
        }

        if pairing(&g1, &g2) != pairing(&g0, &s_g2) {
            return Err(ZkmlError::VerificationFailed {
                reason: "falha na validação de emparelhamento dos compromissos SRS Halo2"
                    .to_string(),
            });
        }

        Ok(())
    }

    /// Calcula o resumo BLAKE3 com separação de domínio dos parâmetros SRS KZG BN256.
    pub fn compute_halo2_srs_digest(params: &ParamsKZG<Bn256>) -> Result<Digest32, ZkmlError> {
        validate_srs(params)?;
        let mut encoded = Vec::new();
        params
            .write_custom(&mut encoded, SerdeFormat::Processed)
            .map_err(|_| ZkmlError::VerificationFailed {
                reason: "falha ao serializar parâmetros SRS Halo2".to_string(),
            })?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(HALO2_SRS_DOMAIN);
        hasher.update(&encoded);
        Ok(Digest32(*hasher.finalize().as_bytes()))
    }

    /// Calcula o resumo BLAKE3 com separação de domínio de uma chave de verificação Halo2.
    pub fn compute_halo2_vk_digest(vk: &VerifyingKey<G1Affine>) -> Result<Digest32, ZkmlError> {
        let mut encoded = Vec::new();
        vk.write(&mut encoded, SerdeFormat::Processed)
            .map_err(|_| ZkmlError::VerificationFailed {
                reason: "falha ao serializar chave de verificação Halo2".to_string(),
            })?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(HALO2_VK_DOMAIN);
        hasher.update(&encoded);
        Ok(Digest32(*hasher.finalize().as_bytes()))
    }

    /// Chave de verificação Halo2-KZG fixada com parâmetros SRS BN256 validados.
    #[derive(Clone, Debug)]
    pub struct PinnedHalo2VerifyingKey {
        verifier_params: ParamsVerifierKZG<Bn256>,
        vk: VerifyingKey<G1Affine>,
        k: u32,
        srs_digest: Digest32,
        vk_digest: Digest32,
    }

    impl PinnedHalo2VerifyingKey {
        /// Valida o SRS KZG BN256 e a estrutura da chave de verificação antes de fixá-la.
        pub fn new(
            params: ParamsKZG<Bn256>,
            vk: VerifyingKey<G1Affine>,
        ) -> Result<Self, ZkmlError> {
            let srs_digest = compute_halo2_srs_digest(&params)?;
            let k = params.k();
            if vk.get_domain().k() != k {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "domínio da chave de verificação Halo2 (k={}) diverge do SRS (k={k})",
                        vk.get_domain().k()
                    ),
                });
            }
            if vk.cs().num_instance_columns() != 1 {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "circuito Halo2 deve expor exatamente 1 coluna de instância pública, encontrado {}",
                        vk.cs().num_instance_columns()
                    ),
                });
            }
            let vk_digest = compute_halo2_vk_digest(&vk)?;
            Ok(Self {
                verifier_params: params,
                vk,
                k,
                srs_digest,
                vk_digest,
            })
        }

        pub fn k(&self) -> u32 {
            self.k
        }

        pub fn srs_digest(&self) -> Digest32 {
            self.srs_digest
        }

        pub fn vk_digest(&self) -> Digest32 {
            self.vk_digest
        }

        fn verify_integrity(&self) -> Result<(), ZkmlError> {
            let recomputed_srs = compute_halo2_srs_digest(&self.verifier_params)?;
            if !bool::from(recomputed_srs.as_bytes().ct_eq(self.srs_digest.as_bytes())) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "resumo do SRS Halo2 diverge do trust root fixado".to_string(),
                });
            }
            let recomputed_vk = compute_halo2_vk_digest(&self.vk)?;
            if !bool::from(recomputed_vk.as_bytes().ct_eq(self.vk_digest.as_bytes())) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "resumo da chave de verificação Halo2 diverge do trust root fixado"
                        .to_string(),
                });
            }
            Ok(())
        }
    }

    /// Backend criptográfico real para verificação de provas Halo2-KZG BN256
    /// habilitado via feature `zkml-halo2`.
    #[derive(Clone, Debug, Default)]
    pub struct Halo2ZkmlBackend {
        pinned_keys: BTreeMap<Digest32, PinnedHalo2VerifyingKey>,
    }

    impl Halo2ZkmlBackend {
        /// Cria um backend Halo2-KZG exigindo uma lista não vazia de chaves de verificação fixadas.
        pub fn new(pinned_keys: Vec<PinnedHalo2VerifyingKey>) -> Result<Self, ZkmlError> {
            if pinned_keys.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "lista de chaves de verificação Halo2 fixadas não pode estar vazia"
                        .to_string(),
                });
            }
            Ok(Self::from_pinned_keys(pinned_keys))
        }

        /// Cria um backend Halo2-KZG a partir de uma lista de chaves fixadas.
        /// Se a lista estiver vazia, toda chamada a `verify` falhará de forma fechada.
        pub fn from_pinned_keys(pinned_keys: Vec<PinnedHalo2VerifyingKey>) -> Self {
            let mut map = BTreeMap::new();
            for key in pinned_keys {
                map.insert(key.vk_digest(), key);
            }
            Self { pinned_keys: map }
        }

        /// Retorna `true` se houver ao menos uma chave de verificação Halo2 fixada.
        pub fn is_configured(&self) -> bool {
            !self.pinned_keys.is_empty()
        }

        /// Retorna os digests de chaves de verificação atualmente fixados.
        pub fn allowed_vk_digests(&self) -> Vec<Digest32> {
            self.pinned_keys.keys().copied().collect()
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
            if proof.proof_bytes.len() > MAX_HALO2_PROOF_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "envelope Halo2-KZG excede limite máximo de {MAX_HALO2_PROOF_BYTES} bytes"
                    ),
                });
            }
            if self.pinned_keys.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "nenhuma chave de verificação Halo2 fixada; falhando de forma fechada"
                        .to_string(),
                });
            }

            let envelope: Halo2KzgProofEnvelope = postcard::from_bytes(&proof.proof_bytes)
                .map_err(|_| ZkmlError::VerificationFailed {
                    reason: "envelope de prova Halo2-KZG malformado".to_string(),
                })?;

            if envelope.version != HALO2_ENVELOPE_VERSION {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "versão de envelope Halo2-KZG não suportada: {}",
                        envelope.version
                    ),
                });
            }
            if envelope.proof_transcript.is_empty()
                || envelope.proof_transcript.len() > MAX_HALO2_TRANSCRIPT_BYTES
            {
                return Err(ZkmlError::VerificationFailed {
                    reason: "transcrição de prova Halo2-KZG fora dos limites permitidos"
                        .to_string(),
                });
            }

            let pinned = self.pinned_keys.get(&envelope.vk_digest).ok_or_else(|| {
                ZkmlError::VerificationFailed {
                    reason: "chave de verificação Halo2 não autorizada na lista de permissões"
                        .to_string(),
                }
            })?;

            pinned.verify_integrity()?;

            if envelope.k != pinned.k() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "parâmetro k do envelope Halo2 diverge do SRS fixado".to_string(),
                });
            }
            if !bool::from(
                envelope
                    .srs_digest
                    .as_bytes()
                    .ct_eq(pinned.srs_digest().as_bytes()),
            ) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "resumo SRS do envelope Halo2 diverge do SRS fixado".to_string(),
                });
            }

            let public_inputs =
                halo2_public_inputs(&proof.model_commitment, input_digest, output_digest);
            let mut transcript =
                Blake2bRead::<_, G1Affine, Challenge255<_>>::init(&envelope.proof_transcript[..]);
            let strategy = SingleStrategy::new(&pinned.verifier_params);

            verify_proof::<KZGCommitmentScheme<Bn256>, VerifierSHPLONK<'_, Bn256>, _, _, _>(
                &pinned.verifier_params,
                &pinned.vk,
                strategy,
                &[&[&public_inputs]],
                &mut transcript,
            )
            .map_err(|_| ZkmlError::VerificationFailed {
                reason: "falha na verificação de emparelhamento KZG BN256 (Halo2)".to_string(),
            })?;

            Ok(())
        }
    }
}

#[cfg(feature = "zkml-halo2")]
pub use halo2_impl::{
    compute_halo2_srs_digest, compute_halo2_vk_digest, halo2_public_inputs, Halo2KzgProofEnvelope,
    Halo2ZkmlBackend, PinnedHalo2VerifyingKey,
};

#[cfg(feature = "zkml-risc0")]
mod risc0_impl {
    use super::*;

    /// Journal público canônico comprometido pelo guest RISC Zero ZKML.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Risc0ZkmlJournal {
        pub model_commitment: Digest32,
        pub input_digest: Digest32,
        pub output_digest: Digest32,
    }

    /// Envelope serializado via `postcard` para recibos criptográficos RISC0-STARK.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Risc0ProofEnvelope {
        pub version: u8,
        pub image_id: Digest32,
        pub journal_bytes: Vec<u8>,
        pub seal_bytes: Vec<u8>,
    }

    /// Backend criptográfico real para verificação de recibos RISC0-STARK
    /// compilado com `risc0-zkvm` (`disable-dev-mode`).
    #[derive(Clone, Debug, Default)]
    pub struct Risc0ZkmlBackend {
        /// Lista obrigatória e não vazia de `image_id` autorizados.
        pub allowed_image_ids: Vec<Digest32>,
    }

    impl Risc0ZkmlBackend {
        /// Cria um backend RISC Zero exigindo uma lista não vazia de `image_id` não nulos.
        pub fn new(allowed_image_ids: Vec<Digest32>) -> Result<Self, ZkmlError> {
            let zero = [0u8; 32];
            if allowed_image_ids.is_empty()
                || allowed_image_ids
                    .iter()
                    .any(|id| bool::from(id.as_bytes().ct_eq(&zero)))
            {
                return Err(ZkmlError::VerificationFailed {
                    reason:
                        "lista de image_id RISC0 fixados deve ser não vazia e conter digests válidos"
                            .to_string(),
                });
            }
            Ok(Self { allowed_image_ids })
        }

        /// Cria um backend RISC Zero com a lista fornecida de `image_id` permitidos.
        /// Uma lista vazia falha de forma fechada em toda verificação.
        pub fn with_allowed_image_ids(allowed_image_ids: Vec<Digest32>) -> Self {
            Self { allowed_image_ids }
        }

        /// Retorna `true` se houver ao menos um `image_id` não nulo fixado.
        pub fn is_configured(&self) -> bool {
            let zero = [0u8; 32];
            self.allowed_image_ids
                .iter()
                .any(|id| !bool::from(id.as_bytes().ct_eq(&zero)))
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
            if proof.proof_bytes.len() > MAX_RISC0_PROOF_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "envelope RISC0-STARK excede limite máximo de {MAX_RISC0_PROOF_BYTES} bytes"
                    ),
                });
            }
            if !self.is_configured() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "nenhum image_id RISC0 fixado; falhando de forma fechada".to_string(),
                });
            }

            let envelope: Risc0ProofEnvelope =
                postcard::from_bytes(&proof.proof_bytes).map_err(|_| {
                    ZkmlError::VerificationFailed {
                        reason: "envelope de recibo RISC0-STARK malformado".to_string(),
                    }
                })?;

            if envelope.version != RISC0_ENVELOPE_VERSION {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "versão de envelope RISC0-STARK não suportada: {}",
                        envelope.version
                    ),
                });
            }
            if envelope.seal_bytes.is_empty()
                || envelope.seal_bytes.len() > MAX_RISC0_SEAL_BYTES
                || envelope.journal_bytes.is_empty()
                || envelope.journal_bytes.len() > MAX_RISC0_JOURNAL_BYTES
            {
                return Err(ZkmlError::VerificationFailed {
                    reason: "selo ou journal RISC0-STARK fora dos limites estritos".to_string(),
                });
            }

            let zero = [0u8; 32];
            if bool::from(envelope.image_id.as_bytes().ct_eq(&zero)) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "image_id RISC0 nulo não é permitido".to_string(),
                });
            }

            let image_id_allowed = self
                .allowed_image_ids
                .iter()
                .any(|allowed| bool::from(allowed.as_bytes().ct_eq(envelope.image_id.as_bytes())));
            if !image_id_allowed {
                return Err(ZkmlError::VerificationFailed {
                    reason: "image_id RISC0 não autorizado na lista de permissões".to_string(),
                });
            }

            let inner: risc0_zkvm::InnerReceipt = postcard::from_bytes(&envelope.seal_bytes)
                .map_err(|_| ZkmlError::VerificationFailed {
                    reason: "selo de recibo RISC Zero malformado".to_string(),
                })?;
            if matches!(inner, risc0_zkvm::InnerReceipt::Fake(_)) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "recibos zkVM simulados (InnerReceipt::Fake) são rejeitados incondicionalmente".to_string(),
                });
            }

            let risc0_receipt = risc0_zkvm::Receipt::new(inner, envelope.journal_bytes.clone());
            let image_id_digest = risc0_zkvm::Digest::from_bytes(*envelope.image_id.as_bytes());
            risc0_receipt
                .verify(image_id_digest)
                .map_err(|_| ZkmlError::VerificationFailed {
                    reason: "falha na verificação criptográfica do recibo RISC Zero zkVM"
                        .to_string(),
                })?;

            let journal: Risc0ZkmlJournal =
                postcard::from_bytes(&envelope.journal_bytes).map_err(|_| {
                    ZkmlError::VerificationFailed {
                        reason: "journal público RISC0-STARK malformado".to_string(),
                    }
                })?;

            let model_ok = bool::from(
                journal
                    .model_commitment
                    .as_bytes()
                    .ct_eq(proof.model_commitment.as_bytes()),
            );
            let input_ok = bool::from(
                journal
                    .input_digest
                    .as_bytes()
                    .ct_eq(input_digest.as_bytes()),
            );
            let output_ok = bool::from(
                journal
                    .output_digest
                    .as_bytes()
                    .ct_eq(output_digest.as_bytes()),
            );
            if !(model_ok && input_ok && output_ok) {
                return Err(ZkmlError::VerificationFailed {
                    reason: "journal RISC0-STARK diverge dos digests de modelo, entrada e saída"
                        .to_string(),
                });
            }

            Ok(())
        }
    }
}

#[cfg(feature = "zkml-risc0")]
pub use risc0_impl::{Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal};

/// Backend composto que roteia provas Halo2-KZG e RISC0-STARK apenas para
/// sub-backends inicializados com trust pins não vazios.
#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
#[derive(Clone, Debug, Default)]
pub struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
impl CompositeZkmlBackend {
    /// Cria um backend composto a partir de backends Halo2-KZG e RISC0-STARK configurados.
    pub fn new(halo2: Halo2ZkmlBackend, risc0: Risc0ZkmlBackend) -> Self {
        Self { halo2, risc0 }
    }

    pub fn halo2(&self) -> &Halo2ZkmlBackend {
        &self.halo2
    }

    pub fn risc0(&self) -> &Risc0ZkmlBackend {
        &self.risc0
    }
}

#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
impl ZkmlBackend for CompositeZkmlBackend {
    fn verify(
        &self,
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> Result<(), ZkmlError> {
        if proof.proof_bytes.is_empty() {
            return Err(ZkmlError::EmptyProof);
        }
        match proof.proof_system.as_str() {
            HALO2_PROOF_SYSTEM => {
                if !self.halo2.is_configured() {
                    return Err(ZkmlError::VerificationFailed {
                        reason:
                            "backend Halo2-KZG sem chaves fixadas no CompositeZkmlBackend; falhando de forma fechada"
                                .to_string(),
                    });
                }
                self.halo2.verify(proof, input_digest, output_digest)
            }
            RISC0_PROOF_SYSTEM => {
                if !self.risc0.is_configured() {
                    return Err(ZkmlError::VerificationFailed {
                        reason:
                            "backend RISC0-STARK sem image_id fixados no CompositeZkmlBackend; falhando de forma fechada"
                                .to_string(),
                    });
                }
                self.risc0.verify(proof, input_digest, output_digest)
            }
            _ => Err(ZkmlError::UnimplementedProofSystem {
                proof_system: proof.proof_system.clone(),
            }),
        }
    }
}

/// Verificador ZKML com falha fechada que delega para um [`ZkmlBackend`] configurado.
pub struct ZkmlVerifier {
    backend: Box<dyn ZkmlBackend>,
}

impl ZkmlVerifier {
    /// Cria um verificador com falha fechada por padrão:
    /// - Sem features ZKML habilitadas, utiliza [`FailClosedZkmlBackend`].
    /// - Com features habilitadas, utiliza backends sem trust pins (que falham de forma fechada
    ///   até que o operador forneça chaves de verificação ou `image_id` fixados via [`Self::with_backend`]).
    #[allow(clippy::needless_return)]
    pub fn new() -> Self {
        #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
        {
            return Self {
                backend: Box::new(CompositeZkmlBackend::default()),
            };
        }

        #[cfg(all(feature = "zkml-halo2", not(feature = "zkml-risc0")))]
        {
            return Self {
                backend: Box::new(Halo2ZkmlBackend::default()),
            };
        }

        #[cfg(all(feature = "zkml-risc0", not(feature = "zkml-halo2")))]
        {
            return Self {
                backend: Box::new(Risc0ZkmlBackend::default()),
            };
        }

        #[cfg(not(any(feature = "zkml-halo2", feature = "zkml-risc0")))]
        {
            Self::fail_closed()
        }
    }

    /// Cria um verificador estritamente fechado respaldado por [`FailClosedZkmlBackend`].
    pub fn fail_closed() -> Self {
        Self {
            backend: Box::new(FailClosedZkmlBackend),
        }
    }

    /// Cria um verificador respaldado pelo backend Halo2-KZG BN256 com chaves fixadas.
    #[cfg(feature = "zkml-halo2")]
    pub fn halo2_kzg(backend: Halo2ZkmlBackend) -> Self {
        Self::with_backend(backend)
    }

    /// Cria um verificador respaldado pelo backend RISC0-STARK com `image_id` fixados.
    #[cfg(feature = "zkml-risc0")]
    pub fn risc0_stark(backend: Risc0ZkmlBackend) -> Self {
        Self::with_backend(backend)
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

    fn forged_halo2_blake3_envelope(
        vk_digest: Digest32,
        model_commitment: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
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
        let tag = Digest32(*hasher.finalize().as_bytes());

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + commitment_bytes.len());
        proof_bytes.extend_from_slice(b"ARKHE-HALO2-v1");
        proof_bytes.extend_from_slice(vk_digest.as_bytes());
        proof_bytes.extend_from_slice(tag.as_bytes());
        proof_bytes.extend_from_slice(commitment_bytes);
        ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        }
    }

    fn forged_risc0_blake3_envelope(
        image_id: Digest32,
        model_commitment: Digest32,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> ZkmlProof {
        let mut jh = blake3::Hasher::new();
        jh.update(b"ARKHE:ZKML:RISC0:JOURNAL:v1:");
        jh.update(model_commitment.as_bytes());
        jh.update(input_digest.as_bytes());
        jh.update(output_digest.as_bytes());
        let journal = Digest32(*jh.finalize().as_bytes());

        let mut sh = blake3::Hasher::new();
        sh.update(b"ARKHE:ZKML:RISC0:SEAL:v1:");
        sh.update(image_id.as_bytes());
        sh.update(journal.as_bytes());
        let seal = Digest32(*sh.finalize().as_bytes());

        let mut proof_bytes = Vec::with_capacity(14 + 32 + 32 + 32);
        proof_bytes.extend_from_slice(b"ARKHE-RISC0-v1");
        proof_bytes.extend_from_slice(image_id.as_bytes());
        proof_bytes.extend_from_slice(journal.as_bytes());
        proof_bytes.extend_from_slice(seal.as_bytes());
        ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.to_string(),
            model_commitment,
            proof_bytes,
        }
    }

    #[test]
    fn default_verifier_fails_closed_on_forged_proofs() {
        let verifier = ZkmlVerifier::default();
        let vk = arkhe_core::hash_blake3(b"halo2-vk-llama3");
        let image_id = arkhe_core::hash_blake3(b"risc0-image-llama3");
        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");

        let forged_halo2 =
            forged_halo2_blake3_envelope(vk, model_commit, in_d, out_d, &[0xABu8; 48]);
        let res_halo2 = verifier.verify(&forged_halo2, &in_d, &out_d);
        #[cfg(not(feature = "zkml-halo2"))]
        assert_eq!(
            res_halo2,
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: HALO2_PROOF_SYSTEM.into(),
            })
        );
        #[cfg(feature = "zkml-halo2")]
        assert!(matches!(
            res_halo2,
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let forged_risc0 = forged_risc0_blake3_envelope(image_id, model_commit, in_d, out_d);
        let res_risc0 = verifier.verify(&forged_risc0, &in_d, &out_d);
        #[cfg(not(feature = "zkml-risc0"))]
        assert_eq!(
            res_risc0,
            Err(ZkmlError::UnimplementedProofSystem {
                proof_system: RISC0_PROOF_SYSTEM.into(),
            })
        );
        #[cfg(feature = "zkml-risc0")]
        assert!(matches!(
            res_risc0,
            Err(ZkmlError::VerificationFailed { .. })
        ));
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
    mod halo2_tests {
        use super::*;
        use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem, Error,
            Instance, Selector,
        };
        use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
        use halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use halo2_axiom::poly::Rotation;
        use halo2_axiom::transcript::{Blake2bWrite, Challenge255, TranscriptWriterBuffer};
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        #[derive(Clone, Debug)]
        struct TestZkmlConfig {
            advice: Column<Advice>,
            instance: Column<Instance>,
            selector: Selector,
        }

        /// Circuito de teste canônico Halo2 que vincula os 6 elementos públicos `Fr`
        /// de `(model_commitment, input_digest, output_digest)` à coluna de instância.
        #[derive(Clone, Debug, Default)]
        struct TestZkmlAttestationCircuit {
            public_limbs: [Value<Fr>; 6],
        }

        impl Circuit<Fr> for TestZkmlAttestationCircuit {
            type Config = TestZkmlConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = ();

            fn without_witnesses(&self) -> Self {
                Self::default()
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                let advice = meta.advice_column();
                let instance = meta.instance_column();
                let selector = meta.selector();
                meta.enable_equality(advice);
                meta.enable_equality(instance);

                // Restrição polinomial simples (a - a == 0) para ativar porta customizada.
                meta.create_gate("identity_gate", |vc| {
                    let s = vc.query_selector(selector);
                    let a = vc.query_advice(advice, Rotation::cur());
                    vec![s * (a.clone() - a)]
                });

                TestZkmlConfig {
                    advice,
                    instance,
                    selector,
                }
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), Error> {
                let cells = layouter.assign_region(
                    || "bind_public_digests",
                    |mut region| {
                        let mut assigned = Vec::with_capacity(6);
                        for (row, limb) in self.public_limbs.iter().enumerate() {
                            config.selector.enable(&mut region, row)?;
                            let cell = region.assign_advice(config.advice, row, *limb);
                            assigned.push(cell);
                        }
                        Ok(assigned)
                    },
                )?;
                for (row, cell) in cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell.cell(), config.instance, row);
                }
                Ok(())
            }
        }

        pub(super) fn build_real_halo2_fixture(
            model: Digest32,
            input: Digest32,
            output: Digest32,
            seed: u64,
        ) -> (PinnedHalo2VerifyingKey, ZkmlProof) {
            let k = 5;
            let mut rng = StdRng::seed_from_u64(seed);
            let params = ParamsKZG::<Bn256>::setup(k, &mut rng);
            let empty_circuit = TestZkmlAttestationCircuit::default();
            let vk = keygen_vk(&params, &empty_circuit).expect("keygen_vk deve ter sucesso");
            let pk =
                keygen_pk(&params, vk.clone(), &empty_circuit).expect("keygen_pk deve ter sucesso");

            let public_inputs = halo2_public_inputs(&model, &input, &output);
            let circuit = TestZkmlAttestationCircuit {
                public_limbs: public_inputs.map(Value::known),
            };

            let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
            create_proof::<KZGCommitmentScheme<Bn256>, ProverSHPLONK<'_, Bn256>, _, _, _, _>(
                &params,
                &pk,
                &[circuit],
                &[&[&public_inputs]],
                &mut rng,
                &mut transcript,
            )
            .expect("create_proof Halo2-KZG deve ter sucesso");
            let proof_transcript = transcript.finalize();

            let pinned = PinnedHalo2VerifyingKey::new(params, vk)
                .expect("PinnedHalo2VerifyingKey deve validar SRS e VK");
            let envelope = Halo2KzgProofEnvelope {
                version: HALO2_ENVELOPE_VERSION,
                vk_digest: pinned.vk_digest(),
                srs_digest: pinned.srs_digest(),
                k: pinned.k(),
                proof_transcript,
            };
            let proof = ZkmlProof {
                proof_system: HALO2_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&envelope)
                    .expect("serialização postcard do envelope Halo2"),
            };
            (pinned, proof)
        }

        #[test]
        fn halo2_kzg_verifies_real_proof_and_rejects_forgeries() {
            let model = arkhe_core::hash_blake3(b"llama3-weights");
            let in_d = arkhe_core::hash_blake3(b"prompt");
            let out_d = arkhe_core::hash_blake3(b"completion");

            let (pinned, proof) = build_real_halo2_fixture(model, in_d, out_d, 42);
            let vk_digest = pinned.vk_digest();

            // 1. Verificador padrão sem trust pins falha de forma fechada.
            assert!(matches!(
                ZkmlVerifier::default().verify(&proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 2. Backend com lista vazia falha de forma fechada.
            assert!(Halo2ZkmlBackend::new(vec![]).is_err());
            let empty_backend =
                ZkmlVerifier::with_backend(Halo2ZkmlBackend::from_pinned_keys(vec![]));
            assert!(matches!(
                empty_backend.verify(&proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 3. Backend com VK e SRS fixados aceita prova KZG real.
            let backend = Halo2ZkmlBackend::new(vec![pinned]).expect("backend Halo2 válido");
            let verifier = ZkmlVerifier::halo2_kzg(backend);
            verifier
                .verify(&proof, &in_d, &out_d)
                .expect("prova Halo2-KZG real deve passar verificação de emparelhamento");

            // 4. Alteração nos digests públicos falha na verificação de emparelhamento.
            let wrong_out = arkhe_core::hash_blake3(b"forged-completion");
            assert!(matches!(
                verifier.verify(&proof, &in_d, &wrong_out),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 5. Adulteração na transcrição KZG falha na verificação de emparelhamento.
            let mut tampered_env: Halo2KzgProofEnvelope =
                postcard::from_bytes(&proof.proof_bytes).unwrap();
            let last_idx = tampered_env.proof_transcript.len() - 1;
            tampered_env.proof_transcript[last_idx] ^= 0x01;
            let tampered_proof = ZkmlProof {
                proof_system: HALO2_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&tampered_env).unwrap(),
            };
            assert!(matches!(
                verifier.verify(&tampered_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 6. Envelope legado forjado com BLAKE3 (`ARKHE-HALO2-v1`) é rejeitado.
            let forged_blake3 =
                forged_halo2_blake3_envelope(vk_digest, model, in_d, out_d, &[0xABu8; 48]);
            assert!(matches!(
                verifier.verify(&forged_blake3, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 7. Prova acima do limite de tamanho é rejeitada antes da desserialização.
            let oversized = ZkmlProof {
                proof_system: HALO2_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: vec![0xAA; MAX_HALO2_PROOF_BYTES + 1],
            };
            assert!(matches!(
                verifier.verify(&oversized, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 8. Chave de verificação não fixada é rejeitada.
            let (other_pinned, _) = build_real_halo2_fixture(model, in_d, out_d, 99);
            let other_verifier =
                ZkmlVerifier::halo2_kzg(Halo2ZkmlBackend::new(vec![other_pinned]).unwrap());
            assert!(matches!(
                other_verifier.verify(&proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }
    }

    #[cfg(feature = "zkml-risc0")]
    mod risc0_tests {
        use super::*;

        const REAL_RISC0_FIXTURE_BYTES: &[u8] =
            include_bytes!("../tests/fixtures/risc0_zkml_receipt.bin");

        #[derive(Deserialize)]
        pub(super) struct Risc0FixtureFile {
            pub model_commitment: [u8; 32],
            pub input_digest: [u8; 32],
            pub output_digest: [u8; 32],
            pub image_id: [u8; 32],
            pub envelope_bytes: Vec<u8>,
        }

        pub(super) fn load_real_risc0_fixture(
        ) -> (Digest32, Digest32, Digest32, Digest32, ZkmlProof) {
            let fixture: Risc0FixtureFile = postcard::from_bytes(REAL_RISC0_FIXTURE_BYTES)
                .expect("fixture RISC0 real deve desserializar corretamente");
            let model = Digest32(fixture.model_commitment);
            let input = Digest32(fixture.input_digest);
            let output = Digest32(fixture.output_digest);
            let image_id = Digest32(fixture.image_id);
            let proof = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: fixture.envelope_bytes,
            };
            (image_id, model, input, output, proof)
        }

        #[test]
        fn risc0_verifies_real_stark_receipt_and_rejects_tampering() {
            let (image_id, model, in_d, out_d, real_proof) = load_real_risc0_fixture();

            // 1. Verificador padrão sem image_id fixados falha fechado mesmo para recibo real.
            assert!(matches!(
                ZkmlVerifier::default().verify(&real_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 2. Backend com allowlist vazia falha fechado.
            let empty_verifier =
                ZkmlVerifier::risc0_stark(Risc0ZkmlBackend::with_allowed_image_ids(vec![]));
            assert!(matches!(
                empty_verifier.verify(&real_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 3. Backend com image_id divergente rejeita recibo real.
            let wrong_img = arkhe_core::hash_blake3(b"different-risc0-guest");
            let wrong_pin_verifier =
                ZkmlVerifier::risc0_stark(Risc0ZkmlBackend::new(vec![wrong_img]).unwrap());
            assert!(matches!(
                wrong_pin_verifier.verify(&real_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 4. Backend com image_id fixado verifica recibo STARK real.
            let verifier =
                ZkmlVerifier::risc0_stark(Risc0ZkmlBackend::new(vec![image_id]).unwrap());
            verifier
                .verify(&real_proof, &in_d, &out_d)
                .expect("recibo RISC Zero STARK real deve passar verificação criptográfica");

            // 5. Divergência em input_digest, output_digest ou model_commitment é rejeitada.
            let wrong_out = arkhe_core::hash_blake3(b"forged-completion");
            assert!(matches!(
                verifier.verify(&real_proof, &in_d, &wrong_out),
                Err(ZkmlError::VerificationFailed { .. })
            ));
            let wrong_in = arkhe_core::hash_blake3(b"forged-prompt");
            assert!(matches!(
                verifier.verify(&real_proof, &wrong_in, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));
            let mut wrong_model_proof = real_proof.clone();
            wrong_model_proof.model_commitment = arkhe_core::hash_blake3(b"wrong-model");
            assert!(matches!(
                verifier.verify(&wrong_model_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 6. Adulteração no selo STARK falha na verificação criptográfica.
            let mut tampered_env: Risc0ProofEnvelope =
                postcard::from_bytes(&real_proof.proof_bytes).unwrap();
            let mid = tampered_env.seal_bytes.len() / 2;
            tampered_env.seal_bytes[mid] ^= 0xFF;
            let tampered_proof = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&tampered_env).unwrap(),
            };
            assert!(matches!(
                verifier.verify(&tampered_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }

        #[test]
        fn risc0_rejects_empty_allowlist_fake_receipt_forged_blake3_and_oversized() {
            let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");
            let model = arkhe_core::hash_blake3(b"llama3-weights");
            let in_d = arkhe_core::hash_blake3(b"prompt");
            let out_d = arkhe_core::hash_blake3(b"completion");

            // 1. Lista de permissões vazia ou com digest nulo é rejeitada.
            assert!(Risc0ZkmlBackend::new(vec![]).is_err());
            assert!(Risc0ZkmlBackend::new(vec![Digest32::ZERO]).is_err());

            // 2. Recibo Fake (InnerReceipt::Fake) é rejeitado incondicionalmente.
            let journal = Risc0ZkmlJournal {
                model_commitment: model,
                input_digest: in_d,
                output_digest: out_d,
            };
            let journal_bytes = postcard::to_allocvec(&journal).unwrap();
            let fake_inner = risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(
                risc0_zkvm::MaybePruned::Pruned(risc0_zkvm::Digest::ZERO),
            ));
            let fake_env = Risc0ProofEnvelope {
                version: RISC0_ENVELOPE_VERSION,
                image_id,
                journal_bytes,
                seal_bytes: postcard::to_allocvec(&fake_inner).unwrap(),
            };
            let fake_proof = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: postcard::to_allocvec(&fake_env).unwrap(),
            };

            // Default verifier sem trust pins falha fechado.
            assert!(matches!(
                ZkmlVerifier::default().verify(&fake_proof, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            let backend = Risc0ZkmlBackend::new(vec![image_id]).unwrap();
            let verifier = ZkmlVerifier::risc0_stark(backend);
            let fake_err = verifier.verify(&fake_proof, &in_d, &out_d).unwrap_err();
            assert!(
                matches!(fake_err, ZkmlError::VerificationFailed { ref reason } if reason.contains("InnerReceipt::Fake")),
                "erro inesperado ao rejeitar recibo Fake: {fake_err:?}"
            );

            // 3. Envelope legado forjado com BLAKE3 (`ARKHE-RISC0-v1`) é rejeitado.
            let forged_blake3 = forged_risc0_blake3_envelope(image_id, model, in_d, out_d);
            assert!(matches!(
                verifier.verify(&forged_blake3, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));

            // 4. Payload acima do limite de tamanho é rejeitado antes da desserialização.
            let oversized = ZkmlProof {
                proof_system: RISC0_PROOF_SYSTEM.to_string(),
                model_commitment: model,
                proof_bytes: vec![0xBB; MAX_RISC0_PROOF_BYTES + 1],
            };
            assert!(matches!(
                verifier.verify(&oversized, &in_d, &out_d),
                Err(ZkmlError::VerificationFailed { .. })
            ));
        }
    }

    #[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
    #[test]
    fn composite_backend_routes_only_to_pinned_backends() {
        let (risc0_image_id, model, in_d, out_d, risc0_proof) =
            risc0_tests::load_real_risc0_fixture();
        let (pinned_halo2, halo2_proof) =
            halo2_tests::build_real_halo2_fixture(model, in_d, out_d, 77);

        // 1. Sem trust pins: falha fechada para ambos os sistemas.
        let unpinned = ZkmlVerifier::default();
        assert!(matches!(
            unpinned.verify(&halo2_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
        assert!(matches!(
            unpinned.verify(&risc0_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 2. Apenas Halo2 configurado: aceita Halo2 real e rejeita RISC0 real sem pins.
        let composite_halo2_only = CompositeZkmlBackend::new(
            Halo2ZkmlBackend::new(vec![pinned_halo2.clone()]).unwrap(),
            Risc0ZkmlBackend::default(),
        );
        let halo2_only_verifier = ZkmlVerifier::with_backend(composite_halo2_only);
        halo2_only_verifier
            .verify(&halo2_proof, &in_d, &out_d)
            .expect("CompositeZkmlBackend deve rotear prova Halo2-KZG válida");
        assert!(matches!(
            halo2_only_verifier.verify(&risc0_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 3. Apenas RISC0 configurado: aceita RISC0 real e rejeita Halo2 real sem pins.
        let composite_risc0_only = CompositeZkmlBackend::new(
            Halo2ZkmlBackend::default(),
            Risc0ZkmlBackend::new(vec![risc0_image_id]).unwrap(),
        );
        let risc0_only_verifier = ZkmlVerifier::with_backend(composite_risc0_only);
        risc0_only_verifier
            .verify(&risc0_proof, &in_d, &out_d)
            .expect("CompositeZkmlBackend deve rotear recibo RISC0-STARK válido");
        assert!(matches!(
            risc0_only_verifier.verify(&halo2_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. Ambos configurados: verifica provas criptográficas reais de ambos os sistemas.
        let composite_both = CompositeZkmlBackend::new(
            Halo2ZkmlBackend::new(vec![pinned_halo2]).unwrap(),
            Risc0ZkmlBackend::new(vec![risc0_image_id]).unwrap(),
        );
        let both_verifier = ZkmlVerifier::with_backend(composite_both);
        both_verifier
            .verify(&halo2_proof, &in_d, &out_d)
            .expect("CompositeZkmlBackend deve verificar prova Halo2-KZG real");
        both_verifier
            .verify(&risc0_proof, &in_d, &out_d)
            .expect("CompositeZkmlBackend deve verificar recibo RISC0-STARK real");
    }
}
