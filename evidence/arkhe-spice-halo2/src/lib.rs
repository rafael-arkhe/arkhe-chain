//! Crate companheiro Halo2-KZG BN256 (SHPLONK) para `arkhe-spice`.
//!
//! Mantém a dependência pesada `halo2-axiom` (`0.5.3`) totalmente isolada fora de
//! `evidence/arkhe-spice`, implementando [`arkhe_spice::ZkmlBackend`] para
//! [`Halo2ZkmlBackend`] (envelopes versionados [`Halo2KzgProofEnvelope`] v2 e
//! cabeçalho binário `ARKHE-HALO2-KZG-v3`) e [`CompositeZkmlBackend`].

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;

use arkhe_core::Digest32;
pub use halo2_axiom;
use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
use halo2_axiom::halo2curves::ff::PrimeField;
use halo2_axiom::plonk::{verify_proof, Circuit, VerifyingKey};
use halo2_axiom::poly::commitment::Params;
use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
use halo2_axiom::poly::kzg::multiopen::VerifierSHPLONK;
use halo2_axiom::poly::kzg::strategy::SingleStrategy;
use halo2_axiom::transcript::{Blake2bRead, Challenge255, TranscriptReadBuffer};
use halo2_axiom::SerdeFormat;
use serde::{Deserialize, Serialize};

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
use arkhe_spice::{Risc0ZkmlBackend, RISC0_PROOF_SYSTEM};
use arkhe_spice::{ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier, HALO2_PROOF_SYSTEM};

/// Versão canônica do envelope JSON [`Halo2KzgProofEnvelope`].
pub const HALO2_ENVELOPE_VERSION: u8 = 2;

/// Prefixo mágico do envelope JSON versionado v2 para provas SNARK Halo2-KZG BN256.
pub const HALO2_KZG_V2_MAGIC: &[u8; 19] = b"ARKHE-HALO2-KZG-v2:";

/// Prefixo mágico binário v3 para envelopes de prova SNARK Halo2-KZG BN256.
/// Envelopes legados `ARKHE-HALO2-v1` ou envelopes v2 sem payload JSON válido são rejeitados.
pub const HALO2_KZG_MAGIC_V3: &[u8; 18] = b"ARKHE-HALO2-KZG-v3";
const HALO2_KZG_HEADER_LEN: usize = 18 + 32 + 4;

/// Limite superior de `k` (domínio `2^k`) aceito na desserialização de SRS e `VerifyingKey`
/// para evitar exaustão de memória em alvos móveis `wasm32`.
pub const MAX_HALO2_K: u32 = 16;

/// Tamanho máximo permitido (16 MiB) para bytes de SRS de cerimônia KZG BN256.
pub const MAX_HALO2_SRS_BYTES: usize = 16 * 1024 * 1024;

/// Tamanho máximo permitido (4 MiB) para bytes serializados de `VerifyingKey`.
pub const MAX_HALO2_VK_BYTES: usize = 4 * 1024 * 1024;

/// Tamanho máximo permitido (1 MiB) para o payload SNARK bruto de uma prova Halo2-KZG.
pub const MAX_HALO2_PROOF_BYTES: usize = 1024 * 1024;

/// Tamanho máximo permitido para o payload JSON do envelope v2 [`Halo2KzgProofEnvelope`]
/// antes de `serde_json::from_slice` (cobrindo representação JSON de `Vec<u8>` de até 1 MiB
/// com folga de metadados).
pub const MAX_HALO2_V2_ENVELOPE_BYTES: usize = MAX_HALO2_PROOF_BYTES * 4 + 4096;

/// Número máximo de colunas fixas aceitas no cabeçalho da `VerifyingKey` antes da alocação.
const MAX_HALO2_FIXED_COLUMNS: u32 = 1024;

/// Versão binária esperada do cabeçalho de `VerifyingKey` em `halo2-axiom 0.5.3`.
const HALO2_VK_VERSION_BYTE: u8 = 0x02;

fn default_halo2_envelope_version() -> u8 {
    HALO2_ENVELOPE_VERSION
}

/// Envelope versionado v2 para provas SNARK Halo2-KZG BN256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Halo2KzgProofEnvelope {
    #[serde(default = "default_halo2_envelope_version")]
    pub version: u8,
    pub vk_digest: Digest32,
    pub snark_bytes: Vec<u8>,
}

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

/// Deriva as 6 instâncias públicas canônicas BN256 `Fr` para
/// `(model_commitment, input_digest, output_digest)`.
pub fn halo2_public_instances(
    model_commitment: &Digest32,
    input_digest: &Digest32,
    output_digest: &Digest32,
) -> [Fr; 6] {
    let (m_lo, m_hi) = digest_to_fr_pair(model_commitment);
    let (i_lo, i_hi) = digest_to_fr_pair(input_digest);
    let (o_lo, o_hi) = digest_to_fr_pair(output_digest);
    [m_lo, m_hi, i_lo, i_hi, o_lo, o_hi]
}

/// Empacota uma transcrição SHPLONK no envelope versionado [`Halo2KzgProofEnvelope`]
/// (`HALO2_ENVELOPE_VERSION = 2`).
pub fn encode_halo2_kzg_v2_proof(
    model_commitment: Digest32,
    vk_digest: Digest32,
    snark_bytes: &[u8],
) -> Result<ZkmlProof, ZkmlError> {
    if snark_bytes.is_empty() {
        return Err(ZkmlError::EmptyProof);
    }
    if snark_bytes.len() > MAX_HALO2_PROOF_BYTES {
        return Err(ZkmlError::VerificationFailed {
            reason: format!(
                "payload SNARK Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
            ),
        });
    }
    let envelope = Halo2KzgProofEnvelope {
        version: HALO2_ENVELOPE_VERSION,
        vk_digest,
        snark_bytes: snark_bytes.to_vec(),
    };
    let json = serde_json::to_vec(&envelope).map_err(|e| ZkmlError::VerificationFailed {
        reason: format!("falha ao serializar envelope Halo2-KZG v2: {e}"),
    })?;
    let mut proof_bytes = Vec::with_capacity(HALO2_KZG_V2_MAGIC.len() + json.len());
    proof_bytes.extend_from_slice(HALO2_KZG_V2_MAGIC);
    proof_bytes.extend_from_slice(&json);
    Ok(ZkmlProof {
        proof_system: HALO2_PROOF_SYSTEM.to_string(),
        model_commitment,
        proof_bytes,
    })
}

/// Empacota os bytes brutos de uma transcrição SHPLONK produzida por um provador externo
/// no formato binário canônico `ARKHE-HALO2-KZG-v3`.
pub fn encode_halo2_kzg_v3_proof(
    model_commitment: Digest32,
    vk_digest: Digest32,
    snark_bytes: &[u8],
) -> Result<ZkmlProof, ZkmlError> {
    if snark_bytes.is_empty() {
        return Err(ZkmlError::EmptyProof);
    }
    if snark_bytes.len() > MAX_HALO2_PROOF_BYTES {
        return Err(ZkmlError::VerificationFailed {
            reason: format!(
                "payload SNARK Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
            ),
        });
    }
    let snark_len =
        u32::try_from(snark_bytes.len()).map_err(|_| ZkmlError::VerificationFailed {
            reason: "tamanho da prova Halo2-KZG excede u32".to_string(),
        })?;

    let mut proof_bytes = Vec::with_capacity(HALO2_KZG_HEADER_LEN + snark_bytes.len());
    proof_bytes.extend_from_slice(HALO2_KZG_MAGIC_V3);
    proof_bytes.extend_from_slice(vk_digest.as_bytes());
    proof_bytes.extend_from_slice(&snark_len.to_be_bytes());
    proof_bytes.extend_from_slice(snark_bytes);

    Ok(ZkmlProof {
        proof_system: HALO2_PROOF_SYSTEM.to_string(),
        model_commitment,
        proof_bytes,
    })
}

fn reject_unchecked_format(format: SerdeFormat) -> Result<(), ZkmlError> {
    if matches!(format, SerdeFormat::RawBytesUnchecked) {
        return Err(ZkmlError::VerificationFailed {
            reason:
                "formato RawBytesUnchecked é proibido na desserialização de artefatos Halo2-KZG"
                    .to_string(),
        });
    }
    Ok(())
}

fn expected_srs_byte_len(k: u32, format: SerdeFormat) -> Result<usize, ZkmlError> {
    reject_unchecked_format(format)?;
    if k == 0 || k > MAX_HALO2_K {
        return Err(ZkmlError::VerificationFailed {
            reason: format!(
                "parâmetro k={k} do SRS Halo2-KZG está fora do intervalo permitido (1..={MAX_HALO2_K})"
            ),
        });
    }
    let n = 1usize
        .checked_shl(k)
        .ok_or_else(|| ZkmlError::VerificationFailed {
            reason: "overflow ao calcular tamanho do domínio 2^k do SRS Halo2-KZG".to_string(),
        })?;
    let (g1_len, g2_len) = match format {
        SerdeFormat::Processed => (32usize, 64usize),
        SerdeFormat::RawBytes => (64usize, 128usize),
        SerdeFormat::RawBytesUnchecked => unreachable!(),
    };
    let g_total = n
        .checked_mul(2)
        .and_then(|v| v.checked_mul(g1_len))
        .ok_or_else(|| ZkmlError::VerificationFailed {
            reason: "overflow ao calcular tamanho esperado do SRS Halo2-KZG".to_string(),
        })?;
    4usize
        .checked_add(g_total)
        .and_then(|v| v.checked_add(2 * g2_len))
        .ok_or_else(|| ZkmlError::VerificationFailed {
            reason: "overflow ao calcular tamanho esperado do SRS Halo2-KZG".to_string(),
        })
}

/// Configuração de confiança para um modelo auditado compilado externamente em Halo2-KZG BN256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Halo2ModelArtifact {
    pub model_commitment: Digest32,
    pub vk_digest: Digest32,
    pub vk_bytes: Vec<u8>,
    pub circuit_k: u32,
    pub srs_digest: Digest32,
}

impl Halo2ModelArtifact {
    /// Calcula o digest BLAKE3 canônico dos bytes serializados de uma `VerifyingKey`.
    pub fn compute_vk_digest(vk_bytes: &[u8]) -> Digest32 {
        arkhe_core::hash_blake3(vk_bytes)
    }

    /// Calcula o digest BLAKE3 canônico dos bytes de um SRS de cerimônia KZG BN256.
    pub fn compute_srs_digest(srs_bytes: &[u8]) -> Digest32 {
        arkhe_core::hash_blake3(srs_bytes)
    }

    /// Valida limites de tamanho, digest BLAKE3 e cabeçalho da `VerifyingKey`
    /// antes de qualquer alocação de curva ou domínio.
    pub fn validate_metadata(&self) -> Result<(), ZkmlError> {
        if self.vk_bytes.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "bytes da VerifyingKey Halo2-KZG estão vazios".to_string(),
            });
        }
        if self.vk_bytes.len() > MAX_HALO2_VK_BYTES {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "bytes da VerifyingKey Halo2-KZG excedem o limite de {MAX_HALO2_VK_BYTES} bytes"
                ),
            });
        }
        if self.circuit_k == 0 || self.circuit_k > MAX_HALO2_K {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "parâmetro k={} do artefato Halo2-KZG está fora do intervalo permitido (1..={MAX_HALO2_K})",
                    self.circuit_k
                ),
            });
        }
        if Self::compute_vk_digest(&self.vk_bytes) != self.vk_digest {
            return Err(ZkmlError::VerificationFailed {
                reason: "hash BLAKE3 dos bytes da VerifyingKey diverge de vk_digest".to_string(),
            });
        }
        if self.vk_bytes.len() < 10 {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho da VerifyingKey Halo2-KZG truncado".to_string(),
            });
        }
        if self.vk_bytes[0] != HALO2_VK_VERSION_BYTE {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "versão inválida no cabeçalho da VerifyingKey Halo2-KZG: 0x{:02x}",
                    self.vk_bytes[0]
                ),
            });
        }
        let header_k = u32::from_le_bytes([
            self.vk_bytes[1],
            self.vk_bytes[2],
            self.vk_bytes[3],
            self.vk_bytes[4],
        ]);
        if header_k != self.circuit_k {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "parâmetro k={header_k} na VerifyingKey diverge de circuit_k={}",
                    self.circuit_k
                ),
            });
        }
        if self.vk_bytes[5] > 1 {
            return Err(ZkmlError::VerificationFailed {
                reason: "flag compress_selectors inválida na VerifyingKey Halo2-KZG".to_string(),
            });
        }
        let num_fixed_columns = u32::from_le_bytes([
            self.vk_bytes[6],
            self.vk_bytes[7],
            self.vk_bytes[8],
            self.vk_bytes[9],
        ]);
        if num_fixed_columns > MAX_HALO2_FIXED_COLUMNS {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "número de colunas fixas ({num_fixed_columns}) da VerifyingKey excede o limite de {MAX_HALO2_FIXED_COLUMNS}"
                ),
            });
        }
        Ok(())
    }
}

/// Parâmetros KZG BN256 carregados estritamente de bytes externos de cerimônia auditada.
#[derive(Clone, Debug)]
pub struct Halo2CeremonySrs {
    params: Arc<ParamsKZG<Bn256>>,
    srs_digest: Digest32,
}

impl Halo2CeremonySrs {
    pub fn from_bytes(srs_bytes: &[u8], expected_srs_digest: Digest32) -> Result<Self, ZkmlError> {
        Self::from_bytes_with_format(srs_bytes, expected_srs_digest, SerdeFormat::RawBytes)
    }

    pub fn from_bytes_with_format(
        srs_bytes: &[u8],
        expected_srs_digest: Digest32,
        format: SerdeFormat,
    ) -> Result<Self, ZkmlError> {
        reject_unchecked_format(format)?;
        if srs_bytes.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason:
                    "bytes do SRS de cerimônia Halo2-KZG estão vazios; falhando de forma fechada"
                        .to_string(),
            });
        }
        if srs_bytes.len() > MAX_HALO2_SRS_BYTES {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "SRS de cerimônia Halo2-KZG excede o limite máximo de {MAX_HALO2_SRS_BYTES} bytes"
                ),
            });
        }
        let actual_digest = Halo2ModelArtifact::compute_srs_digest(srs_bytes);
        if actual_digest != expected_srs_digest {
            return Err(ZkmlError::VerificationFailed {
                reason: "hash BLAKE3 do SRS de cerimônia Halo2-KZG diverge do srs_digest fixado"
                    .to_string(),
            });
        }
        if srs_bytes.len() < 4 {
            return Err(ZkmlError::VerificationFailed {
                reason: "cabeçalho do SRS de cerimônia Halo2-KZG truncado".to_string(),
            });
        }
        let k = u32::from_le_bytes([srs_bytes[0], srs_bytes[1], srs_bytes[2], srs_bytes[3]]);
        let expected_len = expected_srs_byte_len(k, format)?;
        if srs_bytes.len() != expected_len {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "tamanho do SRS de cerimônia Halo2-KZG ({}) diverge do esperado ({expected_len}) para k={k}",
                    srs_bytes.len()
                ),
            });
        }

        let mut cursor = Cursor::new(srs_bytes);
        let params = ParamsKZG::<Bn256>::read_custom(&mut cursor, format).map_err(|e| {
            ZkmlError::VerificationFailed {
                reason: format!("falha ao desserializar SRS de cerimônia Halo2-KZG: {e}"),
            }
        })?;
        if cursor.position() as usize != srs_bytes.len() {
            return Err(ZkmlError::VerificationFailed {
                reason: "bytes excedentes detectados no SRS de cerimônia Halo2-KZG".to_string(),
            });
        }

        Ok(Self {
            params: Arc::new(params),
            srs_digest: actual_digest,
        })
    }

    pub fn srs_digest(&self) -> Digest32 {
        self.srs_digest
    }

    pub fn k(&self) -> u32 {
        self.params.k()
    }
}

/// Artefato de modelo Halo2-KZG verificado contendo a `VerifyingKey<G1Affine>` desserializada.
#[derive(Clone, Debug)]
pub struct Halo2VerifiedArtifact {
    model_commitment: Digest32,
    vk_digest: Digest32,
    circuit_k: u32,
    srs_digest: Digest32,
    vk: Arc<VerifyingKey<G1Affine>>,
}

impl Halo2VerifiedArtifact {
    pub fn from_artifact<C: Circuit<Fr>>(
        artifact: &Halo2ModelArtifact,
        circuit_params: C::Params,
    ) -> Result<Self, ZkmlError> {
        Self::from_artifact_with_format::<C>(artifact, SerdeFormat::RawBytes, circuit_params)
    }

    pub fn from_artifact_with_format<C: Circuit<Fr>>(
        artifact: &Halo2ModelArtifact,
        format: SerdeFormat,
        circuit_params: C::Params,
    ) -> Result<Self, ZkmlError> {
        reject_unchecked_format(format)?;
        artifact.validate_metadata()?;

        let mut cursor = Cursor::new(artifact.vk_bytes.as_slice());
        let vk = VerifyingKey::<G1Affine>::read::<_, C>(&mut cursor, format, circuit_params)
            .map_err(|e| ZkmlError::VerificationFailed {
                reason: format!("falha ao desserializar VerifyingKey Halo2-KZG: {e}"),
            })?;
        if cursor.position() as usize != artifact.vk_bytes.len() {
            return Err(ZkmlError::VerificationFailed {
                reason: "bytes excedentes detectados na VerifyingKey Halo2-KZG".to_string(),
            });
        }
        if vk.get_domain().k() != artifact.circuit_k {
            return Err(ZkmlError::VerificationFailed {
                reason: format!(
                    "domínio k={} da VerifyingKey diverge de circuit_k={}",
                    vk.get_domain().k(),
                    artifact.circuit_k
                ),
            });
        }

        Ok(Self {
            model_commitment: artifact.model_commitment,
            vk_digest: artifact.vk_digest,
            circuit_k: artifact.circuit_k,
            srs_digest: artifact.srs_digest,
            vk: Arc::new(vk),
        })
    }

    pub fn model_commitment(&self) -> Digest32 {
        self.model_commitment
    }

    pub fn vk_digest(&self) -> Digest32 {
        self.vk_digest
    }

    pub fn circuit_k(&self) -> u32 {
        self.circuit_k
    }

    pub fn srs_digest(&self) -> Digest32 {
        self.srs_digest
    }
}

/// Registro de artefatos Halo2-KZG verificados indexado por `model_commitment`.
#[derive(Clone, Debug, Default)]
pub struct Halo2ModelRegistry {
    by_model: HashMap<Digest32, Halo2VerifiedArtifact>,
}

impl Halo2ModelRegistry {
    pub fn empty() -> Self {
        Self {
            by_model: HashMap::new(),
        }
    }

    pub fn new(artifacts: Vec<Halo2VerifiedArtifact>) -> Result<Self, ZkmlError> {
        let mut registry = Self::empty();
        for artifact in artifacts {
            registry.register(artifact)?;
        }
        Ok(registry)
    }

    pub fn from_artifacts<C: Circuit<Fr>>(
        artifacts: &[Halo2ModelArtifact],
        circuit_params: C::Params,
    ) -> Result<Self, ZkmlError>
    where
        C::Params: Clone,
    {
        Self::from_artifacts_with_format::<C>(artifacts, SerdeFormat::RawBytes, circuit_params)
    }

    pub fn from_artifacts_with_format<C: Circuit<Fr>>(
        artifacts: &[Halo2ModelArtifact],
        format: SerdeFormat,
        circuit_params: C::Params,
    ) -> Result<Self, ZkmlError>
    where
        C::Params: Clone,
    {
        let mut registry = Self::empty();
        for artifact in artifacts {
            let verified = Halo2VerifiedArtifact::from_artifact_with_format::<C>(
                artifact,
                format,
                circuit_params.clone(),
            )?;
            registry.register(verified)?;
        }
        Ok(registry)
    }

    pub fn register(&mut self, artifact: Halo2VerifiedArtifact) -> Result<(), ZkmlError> {
        if self.by_model.contains_key(&artifact.model_commitment) {
            return Err(ZkmlError::VerificationFailed {
                reason: "model_commitment duplicado no registro de artefatos Halo2-KZG".to_string(),
            });
        }
        self.by_model.insert(artifact.model_commitment, artifact);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.by_model.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_model.len()
    }

    fn get_by_model(&self, model_commitment: &Digest32) -> Option<&Halo2VerifiedArtifact> {
        self.by_model.get(model_commitment)
    }

    fn values(&self) -> impl Iterator<Item = &Halo2VerifiedArtifact> {
        self.by_model.values()
    }
}

/// Backend criptográfico somente-verificador para provas SNARK Halo2-KZG BN256 (SHPLONK).
#[derive(Clone, Debug)]
pub struct Halo2ZkmlBackend {
    srs: Halo2CeremonySrs,
    registry: Halo2ModelRegistry,
}

impl Halo2ZkmlBackend {
    pub fn new(srs: Halo2CeremonySrs, registry: Halo2ModelRegistry) -> Result<Self, ZkmlError> {
        for artifact in registry.values() {
            if artifact.srs_digest != srs.srs_digest() {
                return Err(ZkmlError::VerificationFailed {
                    reason:
                        "srs_digest do artefato Halo2-KZG diverge do SRS de cerimônia carregado"
                            .to_string(),
                });
            }
            if artifact.circuit_k > srs.k() {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "circuit_k={} do artefato excede k={} do SRS de cerimônia carregado",
                        artifact.circuit_k,
                        srs.k()
                    ),
                });
            }
        }
        Ok(Self { srs, registry })
    }

    pub fn from_raw_artifacts<C: Circuit<Fr>>(
        srs_bytes: &[u8],
        expected_srs_digest: Digest32,
        artifacts: &[Halo2ModelArtifact],
        circuit_params: C::Params,
    ) -> Result<Self, ZkmlError>
    where
        C::Params: Clone,
    {
        let srs = Halo2CeremonySrs::from_bytes(srs_bytes, expected_srs_digest)?;
        let registry = Halo2ModelRegistry::from_artifacts::<C>(artifacts, circuit_params)?;
        Self::new(srs, registry)
    }

    pub fn srs_digest(&self) -> Digest32 {
        self.srs.srs_digest()
    }

    pub fn registered_models_len(&self) -> usize {
        self.registry.len()
    }

    fn decode_envelope(&self, proof_bytes: &[u8]) -> Result<(Digest32, Vec<u8>), ZkmlError> {
        if let Some(json_bytes) = proof_bytes.strip_prefix(HALO2_KZG_V2_MAGIC) {
            if json_bytes.len() > MAX_HALO2_V2_ENVELOPE_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "envelope JSON Halo2-KZG v2 excede o limite de {MAX_HALO2_V2_ENVELOPE_BYTES} bytes"
                    ),
                });
            }
            let envelope: Halo2KzgProofEnvelope =
                serde_json::from_slice(json_bytes).map_err(|e| ZkmlError::VerificationFailed {
                    reason: format!("falha ao desserializar envelope Halo2-KZG v2: {e}"),
                })?;
            if envelope.version != HALO2_ENVELOPE_VERSION {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "versão de envelope Halo2-KZG não suportada: {} (esperada {HALO2_ENVELOPE_VERSION})",
                        envelope.version
                    ),
                });
            }
            if envelope.snark_bytes.is_empty() {
                return Err(ZkmlError::EmptyProof);
            }
            if envelope.snark_bytes.len() > MAX_HALO2_PROOF_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "payload SNARK Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
                    ),
                });
            }
            return Ok((envelope.vk_digest, envelope.snark_bytes));
        }

        if proof_bytes.starts_with(HALO2_KZG_MAGIC_V3) {
            if proof_bytes.len() < HALO2_KZG_HEADER_LEN {
                return Err(ZkmlError::VerificationFailed {
                    reason: "envelope de prova Halo2-KZG truncado".to_string(),
                });
            }
            if proof_bytes.len() > HALO2_KZG_HEADER_LEN + MAX_HALO2_PROOF_BYTES {
                return Err(ZkmlError::VerificationFailed {
                    reason: format!(
                        "envelope de prova Halo2-KZG excede o limite de {MAX_HALO2_PROOF_BYTES} bytes"
                    ),
                });
            }
            let mut vk_arr = [0u8; 32];
            vk_arr.copy_from_slice(&proof_bytes[18..50]);
            let presented_vk_digest = Digest32(vk_arr);

            let mut len_arr = [0u8; 4];
            len_arr.copy_from_slice(&proof_bytes[50..54]);
            let snark_len = u32::from_be_bytes(len_arr) as usize;
            let snark_bytes = &proof_bytes[HALO2_KZG_HEADER_LEN..];
            if snark_bytes.len() != snark_len || snark_bytes.is_empty() {
                return Err(ZkmlError::VerificationFailed {
                    reason: "comprimento do payload SNARK Halo2-KZG inválido".to_string(),
                });
            }
            return Ok((presented_vk_digest, snark_bytes.to_vec()));
        }

        Err(ZkmlError::VerificationFailed {
            reason:
                "cabeçalho de prova Halo2-KZG inválido (esperado ARKHE-HALO2-KZG-v2: ou ARKHE-HALO2-KZG-v3)"
                    .to_string(),
        })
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
        if self.registry.is_empty() {
            return Err(ZkmlError::VerificationFailed {
                reason: "registro de artefatos Halo2-KZG está vazio; falhando de forma fechada"
                    .to_string(),
            });
        }

        let (presented_vk_digest, snark_bytes) = self.decode_envelope(&proof.proof_bytes)?;

        let artifact = self
            .registry
            .get_by_model(&proof.model_commitment)
            .ok_or_else(|| ZkmlError::VerificationFailed {
                reason: "model_commitment da prova não está registrado no registro Halo2-KZG"
                    .to_string(),
            })?;

        if artifact.vk_digest != presented_vk_digest {
            return Err(ZkmlError::VerificationFailed {
                reason:
                    "vk_digest da prova não corresponde à VerifyingKey vinculada ao model_commitment"
                        .to_string(),
            });
        }
        if artifact.srs_digest != self.srs.srs_digest() {
            return Err(ZkmlError::VerificationFailed {
                reason: "srs_digest do artefato diverge do SRS de cerimônia carregado".to_string(),
            });
        }
        if artifact.circuit_k > self.srs.k() {
            return Err(ZkmlError::VerificationFailed {
                reason: "circuit_k do artefato excede o SRS de cerimônia carregado".to_string(),
            });
        }

        let instances =
            halo2_public_instances(&proof.model_commitment, input_digest, output_digest);
        let instance_slices: &[&[Fr]] = &[&instances];
        let strategy = SingleStrategy::new(self.srs.params.as_ref());
        let mut transcript =
            Blake2bRead::<_, G1Affine, Challenge255<_>>::init(snark_bytes.as_slice());

        verify_proof::<
            KZGCommitmentScheme<Bn256>,
            VerifierSHPLONK<'_, Bn256>,
            Challenge255<G1Affine>,
            Blake2bRead<&[u8], G1Affine, Challenge255<G1Affine>>,
            SingleStrategy<'_, Bn256>,
        >(
            self.srs.params.as_ref(),
            artifact.vk.as_ref(),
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

/// Constrói um [`ZkmlVerifier`] respaldado por [`Halo2ZkmlBackend`].
pub fn halo2_zkml_verifier(
    srs: Halo2CeremonySrs,
    registry: Halo2ModelRegistry,
) -> Result<ZkmlVerifier, ZkmlError> {
    Ok(ZkmlVerifier::with_backend(Halo2ZkmlBackend::new(
        srs, registry,
    )?))
}

/// Backend composto que roteia provas Halo2-KZG e RISC0-STARK para seus respectivos
/// verificadores criptográficos reais com listas de permissões explícitas.
#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
#[derive(Clone, Debug)]
pub struct CompositeZkmlBackend {
    halo2: Halo2ZkmlBackend,
    risc0: Risc0ZkmlBackend,
}

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
impl CompositeZkmlBackend {
    pub fn new(halo2: Halo2ZkmlBackend, risc0: Risc0ZkmlBackend) -> Self {
        Self { halo2, risc0 }
    }

    pub fn from_verified(
        srs: Halo2CeremonySrs,
        registry: Halo2ModelRegistry,
        allowed_image_ids: Vec<Digest32>,
    ) -> Result<Self, ZkmlError> {
        Ok(Self {
            halo2: Halo2ZkmlBackend::new(srs, registry)?,
            risc0: Risc0ZkmlBackend::with_allowed_image_ids(allowed_image_ids),
        })
    }
}

#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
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

/// Constrói um [`ZkmlVerifier`] composto para provas Halo2-KZG e RISC0-STARK.
#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub fn composite_zkml_verifier(
    srs: Halo2CeremonySrs,
    registry: Halo2ModelRegistry,
    allowed_image_ids: Vec<Digest32>,
) -> Result<ZkmlVerifier, ZkmlError> {
    Ok(ZkmlVerifier::with_backend(
        CompositeZkmlBackend::from_verified(srs, registry, allowed_image_ids)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    mod halo2_test_fixture {
        use super::*;
        use halo2_axiom::circuit::{Layouter, SimpleFloorPlanner, Value};
        use halo2_axiom::halo2curves::bn256::{Bn256, Fr, G1Affine};
        use halo2_axiom::plonk::{
            create_proof, keygen_pk, keygen_vk, Advice, Circuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, Instance, ProvingKey, Selector,
        };
        use halo2_axiom::poly::kzg::commitment::{KZGCommitmentScheme, ParamsKZG};
        use halo2_axiom::poly::kzg::multiopen::ProverSHPLONK;
        use halo2_axiom::poly::Rotation;
        use halo2_axiom::transcript::{Blake2bWrite, Challenge255, TranscriptWriterBuffer};
        use halo2_axiom::SerdeFormat;
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        pub const TEST_CIRCUIT_K: u32 = 5;

        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct QuantizedLinearParams {
            pub weights: [u64; 4],
            pub bias: u64,
        }

        impl Default for QuantizedLinearParams {
            fn default() -> Self {
                Self {
                    weights: [3, 5, 7, 11],
                    bias: 13,
                }
            }
        }

        #[derive(Clone, Debug)]
        pub struct QuantizedLinearConfig {
            a: Column<Advice>,
            b: Column<Advice>,
            c: Column<Advice>,
            fixed_w: Column<Fixed>,
            s_mul_add: Selector,
            s_pack: Selector,
            s_sq_bias: Selector,
            instance: Column<Instance>,
        }

        #[derive(Clone)]
        pub struct QuantizedLinearLayerCircuit {
            pub params: QuantizedLinearParams,
            pub inputs: [u64; 4],
        }

        impl QuantizedLinearLayerCircuit {
            pub fn new(params: QuantizedLinearParams, inputs: [u64; 4]) -> Self {
                Self { params, inputs }
            }

            pub fn compute_digests(
                params: &QuantizedLinearParams,
                inputs: &[u64; 4],
            ) -> (Digest32, Digest32, Digest32) {
                let model_lo = (params.weights[0] as u128)
                    + ((params.weights[1] as u128) << 16)
                    + ((params.weights[2] as u128) << 32)
                    + ((params.weights[3] as u128) << 48);
                let model_hi = params.bias as u128;

                let input_lo = (inputs[0] as u128)
                    + ((inputs[1] as u128) << 16)
                    + ((inputs[2] as u128) << 32)
                    + ((inputs[3] as u128) << 48);
                let input_hi = (inputs[0] as u128)
                    + (inputs[1] as u128)
                    + (inputs[2] as u128)
                    + (inputs[3] as u128);

                let y = (params.weights[0] as u128) * (inputs[0] as u128)
                    + (params.weights[1] as u128) * (inputs[1] as u128)
                    + (params.weights[2] as u128) * (inputs[2] as u128)
                    + (params.weights[3] as u128) * (inputs[3] as u128)
                    + (params.bias as u128);
                let output_lo = y;
                let output_hi = y * y + (params.bias as u128);

                (
                    u128_pair_to_digest(model_lo, model_hi),
                    u128_pair_to_digest(input_lo, input_hi),
                    u128_pair_to_digest(output_lo, output_hi),
                )
            }
        }

        fn u128_pair_to_digest(lo: u128, hi: u128) -> Digest32 {
            let mut bytes = [0u8; 32];
            bytes[..16].copy_from_slice(&lo.to_le_bytes());
            bytes[16..].copy_from_slice(&hi.to_le_bytes());
            Digest32(bytes)
        }

        impl Circuit<Fr> for QuantizedLinearLayerCircuit {
            type Config = QuantizedLinearConfig;
            type FloorPlanner = SimpleFloorPlanner;
            type Params = QuantizedLinearParams;

            fn without_witnesses(&self) -> Self {
                Self {
                    params: self.params.clone(),
                    inputs: [0; 4],
                }
            }

            fn params(&self) -> Self::Params {
                self.params.clone()
            }

            fn configure_with_params(
                meta: &mut ConstraintSystem<Fr>,
                _params: Self::Params,
            ) -> Self::Config {
                let a = meta.advice_column();
                let b = meta.advice_column();
                let c = meta.advice_column();
                let fixed_w = meta.fixed_column();
                let instance = meta.instance_column();
                let s_mul_add = meta.selector();
                let s_pack = meta.selector();
                let s_sq_bias = meta.selector();

                meta.enable_equality(a);
                meta.enable_equality(b);
                meta.enable_equality(c);
                meta.enable_equality(fixed_w);
                meta.enable_equality(instance);

                meta.create_gate("quantized_mac", |meta| {
                    let s = meta.query_selector(s_mul_add);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let w = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a * w + b - c)]
                });

                meta.create_gate("linear_combine", |meta| {
                    let s = meta.query_selector(s_pack);
                    let a = meta.query_advice(a, Rotation::cur());
                    let b = meta.query_advice(b, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let coeff = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a + coeff * b - c)]
                });

                meta.create_gate("output_sq_plus_bias", |meta| {
                    let s = meta.query_selector(s_sq_bias);
                    let a = meta.query_advice(a, Rotation::cur());
                    let c = meta.query_advice(c, Rotation::cur());
                    let bias = meta.query_fixed(fixed_w, Rotation::cur());
                    vec![s * (a.clone() * a + bias - c)]
                });

                QuantizedLinearConfig {
                    a,
                    b,
                    c,
                    fixed_w,
                    s_mul_add,
                    s_pack,
                    s_sq_bias,
                    instance,
                }
            }

            fn configure(meta: &mut ConstraintSystem<Fr>) -> Self::Config {
                Self::configure_with_params(meta, Self::Params::default())
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fr>,
            ) -> Result<(), PlonkError> {
                let public_cells = layouter.assign_region(
                    || "quantized_linear_layer",
                    |mut region| {
                        let w_fr: [Fr; 4] = self.params.weights.map(Fr::from);
                        let b_fr = Fr::from(self.params.bias);
                        let x_fr: [Fr; 4] = self.inputs.map(Fr::from);
                        let shift16 = Fr::from(1u64 << 16);
                        let shift32 = Fr::from(1u64 << 32);
                        let shift48 = Fr::from(1u64 << 48);

                        let zero_fixed = region.assign_fixed(config.fixed_w, 15, Fr::zero());
                        let mut x_cells = Vec::with_capacity(4);

                        config.s_mul_add.enable(&mut region, 0)?;
                        let x0_c = region.assign_advice(config.a, 0, Value::known(x_fr[0]));
                        x_cells.push(x0_c);
                        let z = region.assign_advice(config.b, 0, Value::known(Fr::zero()));
                        region.constrain_equal(z.cell(), zero_fixed);
                        region.assign_fixed(config.fixed_w, 0, w_fr[0]);
                        let mut acc_val = x_fr[0] * w_fr[0];
                        let mut acc_cell = region.assign_advice(config.c, 0, Value::known(acc_val));

                        for i in 1..4 {
                            config.s_mul_add.enable(&mut region, i)?;
                            let x_c = region.assign_advice(config.a, i, Value::known(x_fr[i]));
                            x_cells.push(x_c);
                            acc_cell.copy_advice(&mut region, config.b, i);
                            region.assign_fixed(config.fixed_w, i, w_fr[i]);
                            acc_val = x_fr[i] * w_fr[i] + acc_val;
                            acc_cell = region.assign_advice(config.c, i, Value::known(acc_val));
                        }

                        config.s_pack.enable(&mut region, 4)?;
                        acc_cell.copy_advice(&mut region, config.a, 4);
                        let bias_fixed = region.assign_fixed(config.fixed_w, 4, b_fr);
                        let one_cell = region.assign_advice(config.b, 4, Value::known(Fr::one()));
                        let one_fixed = region.assign_fixed(config.fixed_w, 14, Fr::one());
                        region.constrain_equal(one_cell.cell(), one_fixed);
                        let y_val = acc_val + b_fr;
                        let o_lo_cell = region.assign_advice(config.c, 4, Value::known(y_val));

                        config.s_sq_bias.enable(&mut region, 5)?;
                        o_lo_cell.copy_advice(&mut region, config.a, 5);
                        let bias_fixed_5 = region.assign_fixed(config.fixed_w, 5, b_fr);
                        region.constrain_equal(bias_fixed, bias_fixed_5);
                        let o_hi_val = y_val * y_val + b_fr;
                        let o_hi_cell = region.assign_advice(config.c, 5, Value::known(o_hi_val));

                        config.s_pack.enable(&mut region, 6)?;
                        x_cells[0].copy_advice(&mut region, config.a, 6);
                        x_cells[1].copy_advice(&mut region, config.b, 6);
                        region.assign_fixed(config.fixed_w, 6, shift16);
                        let p1_val = x_fr[0] + shift16 * x_fr[1];
                        let p1 = region.assign_advice(config.c, 6, Value::known(p1_val));

                        config.s_pack.enable(&mut region, 7)?;
                        p1.copy_advice(&mut region, config.a, 7);
                        x_cells[2].copy_advice(&mut region, config.b, 7);
                        region.assign_fixed(config.fixed_w, 7, shift32);
                        let p2_val = p1_val + shift32 * x_fr[2];
                        let p2 = region.assign_advice(config.c, 7, Value::known(p2_val));

                        config.s_pack.enable(&mut region, 8)?;
                        p2.copy_advice(&mut region, config.a, 8);
                        x_cells[3].copy_advice(&mut region, config.b, 8);
                        region.assign_fixed(config.fixed_w, 8, shift48);
                        let i_lo_val = p2_val + shift48 * x_fr[3];
                        let i_lo_cell = region.assign_advice(config.c, 8, Value::known(i_lo_val));

                        config.s_pack.enable(&mut region, 9)?;
                        x_cells[0].copy_advice(&mut region, config.a, 9);
                        x_cells[1].copy_advice(&mut region, config.b, 9);
                        region.assign_fixed(config.fixed_w, 9, Fr::one());
                        let s1_val = x_fr[0] + x_fr[1];
                        let s1 = region.assign_advice(config.c, 9, Value::known(s1_val));

                        config.s_pack.enable(&mut region, 10)?;
                        s1.copy_advice(&mut region, config.a, 10);
                        x_cells[2].copy_advice(&mut region, config.b, 10);
                        region.assign_fixed(config.fixed_w, 10, Fr::one());
                        let s2_val = s1_val + x_fr[2];
                        let s2 = region.assign_advice(config.c, 10, Value::known(s2_val));

                        config.s_pack.enable(&mut region, 11)?;
                        s2.copy_advice(&mut region, config.a, 11);
                        x_cells[3].copy_advice(&mut region, config.b, 11);
                        region.assign_fixed(config.fixed_w, 11, Fr::one());
                        let i_hi_val = s2_val + x_fr[3];
                        let i_hi_cell = region.assign_advice(config.c, 11, Value::known(i_hi_val));

                        let m_lo_val =
                            w_fr[0] + shift16 * w_fr[1] + shift32 * w_fr[2] + shift48 * w_fr[3];
                        let m_lo_cell = region.assign_fixed(config.fixed_w, 12, m_lo_val);
                        let m_hi_cell = region.assign_fixed(config.fixed_w, 13, b_fr);

                        Ok([
                            m_lo_cell,
                            m_hi_cell,
                            i_lo_cell.cell(),
                            i_hi_cell.cell(),
                            o_lo_cell.cell(),
                            o_hi_cell.cell(),
                        ])
                    },
                )?;

                for (row, cell) in public_cells.into_iter().enumerate() {
                    layouter.constrain_instance(cell, config.instance, row);
                }
                Ok(())
            }
        }

        pub struct ExternalFixture {
            pub srs_bytes: Vec<u8>,
            pub srs_digest: Digest32,
            pub params_kzg: ParamsKZG<Bn256>,
        }

        impl ExternalFixture {
            pub fn new(seed: u8) -> Self {
                let rng = StdRng::from_seed([seed; 32]);
                let params_kzg = ParamsKZG::<Bn256>::setup(TEST_CIRCUIT_K, rng);
                let mut srs_bytes = Vec::new();
                params_kzg
                    .write_custom(&mut srs_bytes, SerdeFormat::RawBytes)
                    .expect("serialização do SRS de teste");
                let srs_digest = Halo2ModelArtifact::compute_srs_digest(&srs_bytes);
                Self {
                    srs_bytes,
                    srs_digest,
                    params_kzg,
                }
            }

            pub fn compile_model(
                &self,
                model_params: QuantizedLinearParams,
            ) -> (Halo2ModelArtifact, ProvingKey<G1Affine>) {
                let empty = QuantizedLinearLayerCircuit::new(model_params.clone(), [0; 4]);
                let vk = keygen_vk(&self.params_kzg, &empty).expect("keygen_vk de teste");
                let vk_bytes = vk.to_bytes(SerdeFormat::RawBytes);
                let vk_digest = Halo2ModelArtifact::compute_vk_digest(&vk_bytes);
                let (model_commitment, _, _) =
                    QuantizedLinearLayerCircuit::compute_digests(&model_params, &[0; 4]);
                let pk = keygen_pk(&self.params_kzg, vk, &empty).expect("keygen_pk de teste");
                let artifact = Halo2ModelArtifact {
                    model_commitment,
                    vk_digest,
                    vk_bytes,
                    circuit_k: TEST_CIRCUIT_K,
                    srs_digest: self.srs_digest,
                };
                (artifact, pk)
            }

            pub fn prove_raw_snark(
                &self,
                model_params: &QuantizedLinearParams,
                artifact: &Halo2ModelArtifact,
                pk: &ProvingKey<G1Affine>,
                inputs: [u64; 4],
            ) -> (Vec<u8>, Digest32, Digest32, Digest32) {
                let (model_commitment, input_digest, output_digest) =
                    QuantizedLinearLayerCircuit::compute_digests(model_params, &inputs);
                assert_eq!(model_commitment, artifact.model_commitment);

                let circuit = QuantizedLinearLayerCircuit::new(model_params.clone(), inputs);
                let instances =
                    halo2_public_instances(&model_commitment, &input_digest, &output_digest);
                let instance_slices: &[&[Fr]] = &[&instances];

                let rng = StdRng::from_seed([0x42; 32]);
                let mut transcript = Blake2bWrite::<_, G1Affine, Challenge255<_>>::init(Vec::new());
                create_proof::<
                    KZGCommitmentScheme<Bn256>,
                    ProverSHPLONK<'_, Bn256>,
                    Challenge255<G1Affine>,
                    _,
                    Blake2bWrite<Vec<u8>, G1Affine, Challenge255<G1Affine>>,
                    _,
                >(
                    &self.params_kzg,
                    pk,
                    &[circuit],
                    &[instance_slices],
                    rng,
                    &mut transcript,
                )
                .expect("geração de prova SHPLONK de teste");

                (
                    transcript.finalize(),
                    model_commitment,
                    input_digest,
                    output_digest,
                )
            }

            pub fn prove_v2(
                &self,
                model_params: &QuantizedLinearParams,
                artifact: &Halo2ModelArtifact,
                pk: &ProvingKey<G1Affine>,
                inputs: [u64; 4],
            ) -> (ZkmlProof, Digest32, Digest32) {
                let (snark_bytes, model_commitment, input_digest, output_digest) =
                    self.prove_raw_snark(model_params, artifact, pk, inputs);
                let proof =
                    encode_halo2_kzg_v2_proof(model_commitment, artifact.vk_digest, &snark_bytes)
                        .expect("empacotamento do envelope v2");
                (proof, input_digest, output_digest)
            }

            pub fn prove_v3(
                &self,
                model_params: &QuantizedLinearParams,
                artifact: &Halo2ModelArtifact,
                pk: &ProvingKey<G1Affine>,
                inputs: [u64; 4],
            ) -> (ZkmlProof, Digest32, Digest32) {
                let (snark_bytes, model_commitment, input_digest, output_digest) =
                    self.prove_raw_snark(model_params, artifact, pk, inputs);
                let proof =
                    encode_halo2_kzg_v3_proof(model_commitment, artifact.vk_digest, &snark_bytes)
                        .expect("empacotamento do envelope v3");
                (proof, input_digest, output_digest)
            }
        }
    }

    #[test]
    fn halo2_backend_verifies_v2_and_v3_envelopes_and_rejects_forgeries() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        assert_eq!(HALO2_ENVELOPE_VERSION, 2);

        let fixture = ExternalFixture::new(0x11);
        let model_a = QuantizedLinearParams {
            weights: [3, 5, 7, 11],
            bias: 13,
        };
        let model_b = QuantizedLinearParams {
            weights: [2, 4, 6, 8],
            bias: 19,
        };
        let (artifact_a, pk_a) = fixture.compile_model(model_a.clone());
        let (artifact_b, pk_b) = fixture.compile_model(model_b.clone());

        let (proof_a_v2, in_d, out_d) =
            fixture.prove_v2(&model_a, &artifact_a, &pk_a, [2, 3, 5, 7]);
        let (proof_a_v3, _, _) = fixture.prove_v3(&model_a, &artifact_a, &pk_a, [2, 3, 5, 7]);
        let (proof_b, in_b, out_b) = fixture.prove_v3(&model_b, &artifact_b, &pk_b, [2, 3, 5, 7]);

        // 1. Verificador padrão de arkhe-spice falha de forma fechada.
        assert!(matches!(
            ZkmlVerifier::new().verify(&proof_a_v2, &in_d, &out_d),
            Err(ZkmlError::UnimplementedProofSystem { .. })
        ));

        // 2. Backend Halo2 aceita envelopes v2 (Halo2KzgProofEnvelope) e v3 válidos.
        let srs = Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, fixture.srs_digest)
            .expect("SRS de cerimônia válido deve carregar");
        let mut registry = Halo2ModelRegistry::empty();
        registry
            .register(
                Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                    &artifact_a,
                    model_a.clone(),
                )
                .expect("VK do modelo A deve desserializar"),
            )
            .unwrap();
        registry
            .register(
                Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                    &artifact_b,
                    model_b.clone(),
                )
                .expect("VK do modelo B deve desserializar"),
            )
            .unwrap();

        let verifier =
            halo2_zkml_verifier(srs.clone(), registry).expect("backend Halo2 deve inicializar");
        assert!(verifier.verify(&proof_a_v2, &in_d, &out_d).is_ok());
        assert!(verifier.verify(&proof_a_v3, &in_d, &out_d).is_ok());
        assert!(verifier.verify(&proof_b, &in_b, &out_b).is_ok());

        // 3. Envelope v2 com versão != 2 é rejeitado fail-closed.
        let (raw_snark, _, _, _) =
            fixture.prove_raw_snark(&model_a, &artifact_a, &pk_a, [2, 3, 5, 7]);
        let bad_version_env = Halo2KzgProofEnvelope {
            version: 1,
            vk_digest: artifact_a.vk_digest,
            snark_bytes: raw_snark,
        };
        let mut bad_ver_bytes = HALO2_KZG_V2_MAGIC.to_vec();
        bad_ver_bytes.extend_from_slice(&serde_json::to_vec(&bad_version_env).unwrap());
        let bad_ver_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: artifact_a.model_commitment,
            proof_bytes: bad_ver_bytes,
        };
        assert!(matches!(
            verifier.verify(&bad_ver_proof, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 4. Digest de saída forjado falha na verificação de emparelhamento SHPLONK.
        let forged_out = arkhe_core::hash_blake3(b"forged-output-digest");
        assert!(matches!(
            verifier.verify(&proof_a_v2, &in_d, &forged_out),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 5. Prova adulterada falha na verificação criptográfica.
        let mut tampered = proof_a_v3.clone();
        let last = tampered.proof_bytes.len() - 1;
        tampered.proof_bytes[last] ^= 0xFF;
        assert!(matches!(
            verifier.verify(&tampered, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 6. Substituição de modelo falha.
        let mut cross_model = proof_a_v2.clone();
        cross_model.model_commitment = artifact_b.model_commitment;
        assert!(matches!(
            verifier.verify(&cross_model, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 7. Envelopes legados `ARKHE-HALO2-v1` ou cabeçalho v2 bruto sem JSON são rejeitados.
        let mut raw_legacy_v2 = proof_a_v3.clone();
        raw_legacy_v2.proof_bytes[..18].copy_from_slice(b"ARKHE-HALO2-KZG-v2");
        assert!(matches!(
            verifier.verify(&raw_legacy_v2, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let mut legacy_v1 = b"ARKHE-HALO2-v1".to_vec();
        legacy_v1.extend_from_slice(artifact_a.vk_digest.as_bytes());
        legacy_v1.extend_from_slice(&[0xAA; 64]);
        let forged_v1 = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: artifact_a.model_commitment,
            proof_bytes: legacy_v1,
        };
        assert!(matches!(
            verifier.verify(&forged_v1, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        // 8. Registro vazio falha de forma fechada.
        let empty_verifier = halo2_zkml_verifier(srs, Halo2ModelRegistry::empty())
            .expect("backend vazio inicializa em modo fail-closed");
        assert!(matches!(
            empty_verifier.verify(&proof_a_v2, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[test]
    fn halo2_backend_rejects_unpinned_srs_and_enforces_size_limits() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x22);
        let other_fixture = ExternalFixture::new(0x33);
        let model = QuantizedLinearParams::default();
        let (artifact, _) = fixture.compile_model(model.clone());

        let wrong_digest = arkhe_core::hash_blake3(b"unpinned-ceremony-srs");
        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, wrong_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&[], fixture.srs_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let other_srs =
            Halo2CeremonySrs::from_bytes(&other_fixture.srs_bytes, other_fixture.srs_digest)
                .expect("outro SRS válido");
        let verified_artifact =
            Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(&artifact, model)
                .expect("VK válida");
        let reg = Halo2ModelRegistry::new(vec![verified_artifact]).unwrap();
        assert!(matches!(
            Halo2ZkmlBackend::new(other_srs, reg),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let fake_huge_k = (MAX_HALO2_K + 10).to_le_bytes();
        let fake_huge_digest = Halo2ModelArtifact::compute_srs_digest(&fake_huge_k);
        assert!(matches!(
            Halo2CeremonySrs::from_bytes(&fake_huge_k, fake_huge_digest),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let oversized_vk = vec![0x02u8; MAX_HALO2_VK_BYTES + 1];
        let oversized_artifact = Halo2ModelArtifact {
            model_commitment: arkhe_core::hash_blake3(b"oversized-model"),
            vk_digest: Halo2ModelArtifact::compute_vk_digest(&oversized_vk),
            vk_bytes: oversized_vk,
            circuit_k: 5,
            srs_digest: fixture.srs_digest,
        };
        assert!(matches!(
            Halo2VerifiedArtifact::from_artifact::<QuantizedLinearLayerCircuit>(
                &oversized_artifact,
                QuantizedLinearParams::default(),
            ),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        assert!(matches!(
            Halo2CeremonySrs::from_bytes_with_format(
                &fixture.srs_bytes,
                fixture.srs_digest,
                halo2_axiom::SerdeFormat::RawBytesUnchecked,
            ),
            Err(ZkmlError::VerificationFailed { .. })
        ));
    }

    #[test]
    fn halo2_v2_envelope_rejects_oversized_json_before_parse_and_unknown_fields() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x55);
        let model = QuantizedLinearParams::default();
        let (artifact, pk) = fixture.compile_model(model.clone());
        let (proof_v2, in_d, out_d) = fixture.prove_v2(&model, &artifact, &pk, [2, 3, 5, 7]);

        let srs = Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, fixture.srs_digest)
            .expect("SRS de cerimônia válido deve carregar");
        let registry = Halo2ModelRegistry::from_artifacts::<QuantizedLinearLayerCircuit>(
            std::slice::from_ref(&artifact),
            model,
        )
        .expect("registro de artefatos válido");
        let verifier = halo2_zkml_verifier(srs, registry).expect("backend Halo2 deve inicializar");

        // 1. Envelope v2 válido inflado acima de MAX_HALO2_V2_ENVELOPE_BYTES deve falhar
        //    antes do parse JSON (rejeição O(1) por tamanho).
        let mut oversized_valid = proof_v2.clone();
        let current_json_len = oversized_valid.proof_bytes.len() - HALO2_KZG_V2_MAGIC.len();
        let pad_len = (MAX_HALO2_V2_ENVELOPE_BYTES + 1).saturating_sub(current_json_len);
        oversized_valid
            .proof_bytes
            .resize(oversized_valid.proof_bytes.len() + pad_len, b' ');
        let err_oversized = verifier
            .verify(&oversized_valid, &in_d, &out_d)
            .expect_err("envelope v2 acima de MAX_HALO2_V2_ENVELOPE_BYTES deve ser rejeitado");
        match err_oversized {
            ZkmlError::VerificationFailed { reason } => {
                assert!(
                    reason.contains(&MAX_HALO2_V2_ENVELOPE_BYTES.to_string()),
                    "motivo deve citar o teto MAX_HALO2_V2_ENVELOPE_BYTES, recebido: {reason}"
                );
            }
            other => panic!("erro inesperado para envelope v2 acima do limite: {other:?}"),
        }

        // 2. Buffer JSON malformado acima do limite também deve ser rejeitado antes de serde_json.
        let mut oversized_invalid_bytes =
            Vec::with_capacity(HALO2_KZG_V2_MAGIC.len() + MAX_HALO2_V2_ENVELOPE_BYTES + 1);
        oversized_invalid_bytes.extend_from_slice(HALO2_KZG_V2_MAGIC);
        oversized_invalid_bytes.push(b'{');
        oversized_invalid_bytes.resize(
            HALO2_KZG_V2_MAGIC.len() + MAX_HALO2_V2_ENVELOPE_BYTES + 1,
            b' ',
        );
        let oversized_invalid = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: artifact.model_commitment,
            proof_bytes: oversized_invalid_bytes,
        };
        match verifier
            .verify(&oversized_invalid, &in_d, &out_d)
            .expect_err("payload JSON inválido acima do limite deve ser rejeitado antes do parse")
        {
            ZkmlError::VerificationFailed { reason } => {
                assert!(
                    reason.contains(&MAX_HALO2_V2_ENVELOPE_BYTES.to_string()),
                    "rejeição deve ocorrer pelo limite de tamanho antes do parse JSON, recebido: {reason}"
                );
            }
            other => panic!("erro inesperado para payload inválido acima do limite: {other:?}"),
        }

        // 3. Halo2KzgProofEnvelope rejeita campos desconhecidos na desserialização e no verificador.
        let valid_json = proof_v2
            .proof_bytes
            .strip_prefix(HALO2_KZG_V2_MAGIC)
            .expect("prefixo v2 válido");
        let mut env_value: serde_json::Value =
            serde_json::from_slice(valid_json).expect("JSON de envelope v2 válido");
        env_value
            .as_object_mut()
            .expect("envelope v2 deve ser objeto JSON")
            .insert("unknown_field".to_string(), serde_json::json!(true));
        let tampered_env_json = serde_json::to_vec(&env_value).unwrap();
        let env_err = serde_json::from_slice::<Halo2KzgProofEnvelope>(&tampered_env_json)
            .expect_err("Halo2KzgProofEnvelope deve rejeitar campo desconhecido");
        assert!(
            env_err.to_string().contains("unknown field"),
            "esperado erro de campo desconhecido em Halo2KzgProofEnvelope, obtido: {env_err}"
        );
        let mut unknown_field_proof_bytes = HALO2_KZG_V2_MAGIC.to_vec();
        unknown_field_proof_bytes.extend_from_slice(&tampered_env_json);
        let unknown_field_proof = ZkmlProof {
            proof_system: HALO2_PROOF_SYSTEM.into(),
            model_commitment: artifact.model_commitment,
            proof_bytes: unknown_field_proof_bytes,
        };
        let verify_err = verifier
            .verify(&unknown_field_proof, &in_d, &out_d)
            .expect_err("campo desconhecido em Halo2KzgProofEnvelope deve ser rejeitado");
        assert!(
            matches!(
                &verify_err,
                ZkmlError::VerificationFailed { reason } if reason.contains("unknown field")
            ),
            "esperado erro de campo desconhecido em Halo2KzgProofEnvelope, obtido: {verify_err:?}"
        );

        // 4. Halo2ModelArtifact rejeita campos desconhecidos na desserialização.
        let mut artifact_value = serde_json::to_value(&artifact).expect("artefato serializável");
        artifact_value
            .as_object_mut()
            .expect("artefato deve ser objeto JSON")
            .insert("unexpected_meta".to_string(), serde_json::json!("forged"));
        let artifact_err = serde_json::from_value::<Halo2ModelArtifact>(artifact_value)
            .expect_err("Halo2ModelArtifact deve rejeitar campo desconhecido");
        assert!(
            artifact_err.to_string().contains("unknown field"),
            "esperado erro de campo desconhecido em Halo2ModelArtifact, obtido: {artifact_err}"
        );
    }

    #[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
    #[test]
    fn composite_backend_routes_halo2_and_risc0_with_mandatory_allowlists() {
        use halo2_test_fixture::{
            ExternalFixture, QuantizedLinearLayerCircuit, QuantizedLinearParams,
        };

        let fixture = ExternalFixture::new(0x44);
        let model_params = QuantizedLinearParams::default();
        let (artifact, pk) = fixture.compile_model(model_params.clone());
        let (halo2_proof_v2, in_d, out_d) =
            fixture.prove_v2(&model_params, &artifact, &pk, [1, 2, 3, 4]);
        let image_id = arkhe_core::hash_blake3(b"risc0-guest-image");

        let srs = Halo2CeremonySrs::from_bytes(&fixture.srs_bytes, fixture.srs_digest)
            .expect("SRS de cerimônia válido");
        let registry = Halo2ModelRegistry::from_artifacts::<QuantizedLinearLayerCircuit>(
            std::slice::from_ref(&artifact),
            model_params,
        )
        .expect("registro de artefatos válido");

        let composite = composite_zkml_verifier(srs, registry, vec![image_id])
            .expect("verificador composto deve inicializar");

        assert!(composite.verify(&halo2_proof_v2, &in_d, &out_d).is_ok());

        let forged_risc0 = ZkmlProof {
            proof_system: RISC0_PROOF_SYSTEM.into(),
            model_commitment: artifact.model_commitment,
            proof_bytes: b"ARKHE-RISC0-v1forged".to_vec(),
        };
        assert!(matches!(
            composite.verify(&forged_risc0, &in_d, &out_d),
            Err(ZkmlError::VerificationFailed { .. })
        ));

        let unknown = ZkmlProof {
            proof_system: "Unknown-ZKP".into(),
            model_commitment: artifact.model_commitment,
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
