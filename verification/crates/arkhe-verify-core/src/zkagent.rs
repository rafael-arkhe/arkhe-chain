//! Contrato verificável `.zkagent` para empacotamento de provas SNARK de execução
//! de agente integradas aos recibos AFiR v2 ([`crate::afir`]) e provas de inclusão
//! `AKG-MMR-v2` ([`crate::mmr`]).
//!
//! Este módulo reutiliza diretamente a camada canônica de recibos AFiR v2 (ML-DSA-65 /
//! NIST FIPS 204) e a camada canônica `AKG-MMR-v2` (BLAKE3), sem duplicá-las, impondo
//! validação estritamente *fail-closed* sobre integridade estrutural, vínculo com
//! `receipt_id` / raiz MMR e verificação determinística da prova SNARK.

use crate::afir::{self, AfirError, AfirV2Receipt};
use crate::mmr::{self, InclusionProof, Mmr, MmrError};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Versão canônica do formato de envelope `.zkagent`.
pub const ZKAGENT_FORMAT_VERSION: u8 = 1;

/// Identificador canônico de schema do envelope `.zkagent` compartilhado entre Rust e Python.
pub const ZKAGENT_ENVELOPE_SCHEMA: &str = "arkhe-zkagent/v1";

/// Extensão canônica de arquivo para pacotes verificáveis de execução de agente.
pub const ZKAGENT_FILE_EXTENSION: &str = ".zkagent";

/// Prefixo binário mágico de enquadramento do formato `.zkagent` v1.
pub const ZKAGENT_MAGIC: &[u8; 16] = b"ARKHE:ZKAGENT:v1";

/// Domínio canônico BLAKE3 para derivação do `receipt_id` de um recibo AFiR v2.
pub const ZKAGENT_RECEIPT_ID_DOMAIN: &[u8] = b"ARKHE:ZKAGENT:RECEIPT_ID:v1\0";

/// Domínio canônico BLAKE3 para o payload da folha MMR associada ao recibo AFiR v2.
pub const ZKAGENT_MMR_LEAF_DOMAIN: &[u8] = b"ARKHE:ZKAGENT:MMR_LEAF:v1\0";

/// Domínio canônico BLAKE3 para o compromisso de entradas públicas da prova SNARK.
pub const ZKAGENT_STATEMENT_DOMAIN: &[u8] = b"ARKHE:ZKAGENT:STATEMENT:v1\0";

/// Limite máximo de tamanho serializado de um envelope `.zkagent` (8 MiB).
pub const ZKAGENT_ENVELOPE_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Limite máximo de tamanho dos bytes brutos de uma prova SNARK (4 MiB).
pub const ZKAGENT_MAX_PROOF_BYTES: usize = 4 * 1024 * 1024;

/// Identificador canônico do esquema Groth16 sobre BN254 (alinhado a `ProofSchemeId`).
pub const PROOF_SCHEME_BN254_GROTH16: &str = "PROOF_SCHEME_BN254_GROTH16";

/// Identificador canônico do esquema Groth16 sobre BLS12-381 (alinhado a `ProofSchemeId`).
pub const PROOF_SCHEME_BLS12_381_GROTH16: &str = "PROOF_SCHEME_BLS12_381_GROTH16";

/// Identificador canônico do esquema pós-quântico STARK baseado em hash (alinhado a `ProofSchemeId`).
pub const PROOF_SCHEME_PQ_STARK_HASH: &str = "PROOF_SCHEME_PQ_STARK_HASH";

/// Esquemas de prova canônicos suportados pelo contrato `.zkagent` (alinhados a `ProofSchemeId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SnarkScheme {
    /// Groth16 sobre curva BN254 (`PROOF_SCHEME_BN254_GROTH16`).
    #[serde(rename = "PROOF_SCHEME_BN254_GROTH16")]
    Bn254Groth16,
    /// Groth16 sobre curva BLS12-381 (`PROOF_SCHEME_BLS12_381_GROTH16`).
    #[serde(rename = "PROOF_SCHEME_BLS12_381_GROTH16")]
    Bls12381Groth16,
    /// STARK pós-quântico baseado em hash (`PROOF_SCHEME_PQ_STARK_HASH`).
    #[serde(rename = "PROOF_SCHEME_PQ_STARK_HASH")]
    PqStarkHash,
}

impl SnarkScheme {
    /// Retorna o identificador textual canônico do esquema de prova.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bn254Groth16 => PROOF_SCHEME_BN254_GROTH16,
            Self::Bls12381Groth16 => PROOF_SCHEME_BLS12_381_GROTH16,
            Self::PqStarkHash => PROOF_SCHEME_PQ_STARK_HASH,
        }
    }

    /// Converte uma string de esquema em [`SnarkScheme`], falhando fechado para valores desconhecidos.
    pub fn parse(raw: &str) -> Result<Self, ZkAgentError> {
        match raw {
            PROOF_SCHEME_BN254_GROTH16 => Ok(Self::Bn254Groth16),
            PROOF_SCHEME_BLS12_381_GROTH16 => Ok(Self::Bls12381Groth16),
            PROOF_SCHEME_PQ_STARK_HASH => Ok(Self::PqStarkHash),
            other => Err(ZkAgentError::UnsupportedSnarkScheme {
                scheme: other.to_string(),
            }),
        }
    }
}

/// Metadados canônicos da execução do agente vinculados ao recibo AFiR v2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentExecutionMetadata {
    /// Identificador único do agente executor (não vazio).
    pub agent_id: String,
    /// Identificador da sessão de execução (deve coincidir com `afir_receipt.session_id`).
    pub session_id: String,
    /// Número de sequência monotônico da execução (deve coincidir com `afir_receipt.sequence_number`).
    pub sequence_number: u64,
    /// CID dos pesos do modelo utilizados (deve coincidir com `afir_receipt.model_weights_cid`).
    pub model_weights_cid: String,
    /// Instante Unix em segundos da execução (deve coincidir com `afir_receipt.timestamp`).
    pub executed_at_unix_secs: u64,
    /// Compromisso BLAKE3 de 32 bytes da política governante ativa.
    pub policy_digest: [u8; 32],
    /// Compromisso BLAKE3 de 32 bytes da trilha determinística de execução do agente.
    pub trace_digest: [u8; 32],
}

/// Compromissos criptográficos das entradas, saídas e transição de estado do agente.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIoCommitments {
    /// Digest BLAKE3 das entradas (deve coincidir com `afir_receipt.input_digest`).
    pub input_digest: [u8; 32],
    /// Digest BLAKE3 das saídas (deve coincidir com `afir_receipt.output_digest`).
    pub output_digest: [u8; 32],
    /// Digest BLAKE3 do estado do agente antes da execução.
    pub state_before_digest: [u8; 32],
    /// Digest BLAKE3 do estado do agente após a execução.
    pub state_after_digest: [u8; 32],
}

/// Vínculo criptográfico obrigatório entre o pacote `.zkagent`, o recibo AFiR v2
/// e a inclusão comprovada em `AKG-MMR-v2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AfirMmrBinding {
    /// Identificador criptográfico determinístico do recibo AFiR v2.
    pub receipt_id: [u8; 32],
    /// Recibo AFiR v2 canônico assinado em ML-DSA-65 (reutilizado de [`crate::afir`]).
    pub afir_receipt: AfirV2Receipt,
    /// Raiz `AKG-MMR-v2` (bagged peak root) onde o recibo está ancorado.
    pub mmr_root: [u8; 32],
    /// Hash da folha `AKG-MMR-v2` correspondente ao recibo AFiR v2.
    pub mmr_leaf_hash: [u8; 32],
    /// Prova de inclusão `AKG-MMR-v2` (reutilizada de [`crate::mmr`]).
    pub mmr_inclusion_proof: InclusionProof,
}

/// Envelope da prova SNARK vinculada às entradas públicas canônicas da execução.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnarkProofEnvelope {
    /// Identificador canônico do esquema de prova (ex.: `PROOF_SCHEME_BN254_GROTH16`).
    pub scheme: String,
    /// Identificador da chave de verificação (*verifying key*) fixada pela política.
    pub verifying_key_id: String,
    /// Digest BLAKE3 de 32 bytes da chave de verificação esperada.
    pub verifying_key_digest: [u8; 32],
    /// Digest BLAKE3 de 32 bytes das entradas públicas da declaração SNARK.
    pub public_inputs_digest: [u8; 32],
    /// Bytes brutos da prova SNARK.
    pub proof_bytes: Vec<u8>,
}

/// Pacote verificável `.zkagent` v1 completo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkAgentPackage {
    /// Identificador canônico de schema do envelope (deve ser [`ZKAGENT_ENVELOPE_SCHEMA`]).
    pub schema: String,
    /// Versão do formato `.zkagent` (deve ser [`ZKAGENT_FORMAT_VERSION`]).
    pub version: u8,
    /// Metadados da execução do agente.
    pub metadata: AgentExecutionMetadata,
    /// Compromissos criptográficos de entrada, saída e estado.
    pub io_commitments: AgentIoCommitments,
    /// Vínculo obrigatório ao recibo AFiR v2 e à árvore `AKG-MMR-v2`.
    pub afir_mmr: AfirMmrBinding,
    /// Prova SNARK e referências de chave de verificação.
    pub snark: SnarkProofEnvelope,
}

/// Chave de verificação SNARK fixada na política de confiança.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedVerifyingKey {
    /// Identificador canônico da chave de verificação.
    pub verifying_key_id: String,
    /// Esquema SNARK associado à chave.
    pub scheme: SnarkScheme,
    /// Digest BLAKE3 de 32 bytes da chave de verificação.
    pub verifying_key_digest: [u8; 32],
}

/// Política de confiança explícita (sem *fallbacks* implícitos) para verificação `.zkagent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkAgentTrustPolicy {
    /// Chaves públicas ML-DSA-65 confiáveis para validação do recibo AFiR v2.
    pub trusted_afir_public_keys: Vec<Vec<u8>>,
    /// Conjunto explícito de esquemas SNARK autorizados.
    pub allowed_schemes: Vec<SnarkScheme>,
    /// Conjunto explícito de chaves de verificação SNARK fixadas.
    pub trusted_verifying_keys: Vec<PinnedVerifyingKey>,
    /// Raiz MMR esperada por âncora externa opcional (se presente, deve coincidir exatamente).
    pub expected_mmr_root: Option<[u8; 32]>,
}

/// Relatório determinístico emitido após verificação completa de um pacote `.zkagent`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkAgentVerificationReport {
    /// Versão verificada do pacote `.zkagent`.
    pub version: u8,
    /// Identificador do agente verificado.
    pub agent_id: String,
    /// Identificador da sessão verificada.
    pub session_id: String,
    /// Identificador criptográfico do recibo AFiR v2 verificado.
    pub receipt_id: [u8; 32],
    /// Raiz `AKG-MMR-v2` verificada.
    pub mmr_root: [u8; 32],
    /// Índice da folha no `AKG-MMR-v2`.
    pub mmr_leaf_index: u64,
    /// Esquema SNARK validado.
    pub scheme: SnarkScheme,
    /// Identificador da chave de verificação SNARK validada.
    pub verifying_key_id: String,
    /// Digest das entradas públicas da declaração SNARK verificada.
    pub public_inputs_digest: [u8; 32],
}

/// Erros tipados *fail-closed* para empacotamento e verificação do formato `.zkagent`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZkAgentError {
    #[error("FAIL_CLOSED: cabeçalho mágico `.zkagent` inválido")]
    InvalidMagic,

    #[error(
        "FAIL_CLOSED: envelope `.zkagent` excede o tamanho máximo permitido ({len} > {max} bytes)"
    )]
    EnvelopeTooLarge { len: usize, max: usize },

    #[error("FAIL_CLOSED: envelope `.zkagent` malformado: {reason}")]
    MalformedEnvelope { reason: String },

    #[error(
        "FAIL_CLOSED: schema `.zkagent` não suportado: esperado `{expected}`, recebido `{actual}`"
    )]
    UnsupportedSchema {
        expected: &'static str,
        actual: String,
    },

    #[error(
        "FAIL_CLOSED: versão `.zkagent` não suportada: esperado {expected}, recebido {actual}"
    )]
    UnsupportedVersion { expected: u8, actual: u8 },

    #[error("FAIL_CLOSED: campo obrigatório `{field}` está vazio ou composto apenas por espaços")]
    EmptyField { field: &'static str },

    #[error("FAIL_CLOSED: digest obrigatório `{field}` não pode ser composto apenas por zeros")]
    ZeroDigest { field: &'static str },

    #[error("FAIL_CLOSED: timestamp de execução do agente não pode ser zero")]
    ZeroTimestamp,

    #[error("FAIL_CLOSED: política de confiança `.zkagent` incompleta (campo `{field}` vazio)")]
    EmptyTrustPolicy { field: &'static str },

    #[error("FAIL_CLOSED: falha na verificação do recibo AFiR v2: {0}")]
    AfirVerificationFailed(#[from] AfirError),

    #[error(
        "FAIL_CLOSED: `receipt_id` do pacote `.zkagent` diverge do identificador canônico do recibo AFiR v2"
    )]
    ReceiptIdMismatch,

    #[error(
        "FAIL_CLOSED: metadado `{field}` do pacote `.zkagent` diverge do recibo AFiR v2 vinculado"
    )]
    MetadataAfirMismatch { field: &'static str },

    #[error(
        "FAIL_CLOSED: compromisso `{field}` do pacote `.zkagent` diverge do recibo AFiR v2 vinculado"
    )]
    IoCommitmentAfirMismatch { field: &'static str },

    #[error("FAIL_CLOSED: `mmr_leaf_hash` diverge do hash canônico da folha AFiR no `AKG-MMR-v2`")]
    MmrLeafHashMismatch,

    #[error(
        "FAIL_CLOSED: `mmr_root` do pacote `.zkagent` diverge da raiz MMR esperada pela política"
    )]
    MmrRootMismatch,

    #[error("FAIL_CLOSED: prova de inclusão `AKG-MMR-v2` inválida: {0}")]
    MmrInclusionFailed(#[from] MmrError),

    #[error("FAIL_CLOSED: esquema SNARK `{scheme}` inválido ou não suportado")]
    UnsupportedSnarkScheme { scheme: String },

    #[error("FAIL_CLOSED: esquema SNARK `{scheme}` não autorizado pela política de confiança")]
    DisallowedSnarkScheme { scheme: String },

    #[error(
        "FAIL_CLOSED: chave de verificação SNARK `{verifying_key_id}` não consta na política de confiança"
    )]
    UntrustedVerifyingKey { verifying_key_id: String },

    #[error(
        "FAIL_CLOSED: `verifying_key_digest` diverge da chave de verificação fixada na política"
    )]
    VerifyingKeyDigestMismatch,

    #[error(
        "FAIL_CLOSED: `public_inputs_digest` diverge da declaração canônica vinculada ao recibo AFiR/MMR"
    )]
    PublicInputsDigestMismatch,

    #[error("FAIL_CLOSED: os bytes da prova SNARK estão vazios")]
    EmptySnarkProof,

    #[error("FAIL_CLOSED: prova SNARK excede o tamanho máximo permitido ({len} > {max} bytes)")]
    SnarkProofTooLarge { len: usize, max: usize },

    #[error("FAIL_CLOSED: verificação criptográfica da prova SNARK falhou: {reason}")]
    SnarkVerificationFailed { reason: String },
}

/// Interface determinística de backend criptográfico para verificação de provas SNARK.
pub trait SnarkProofVerifier: Send + Sync {
    /// Verifica deterministicamente uma prova SNARK para o esquema, chave de verificação
    /// e digest de entradas públicas fornecidos.
    fn verify_snark_proof(
        &self,
        scheme: SnarkScheme,
        verifying_key_id: &str,
        verifying_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
        proof_bytes: &[u8],
    ) -> Result<(), ZkAgentError>;
}

/// Interface de verificação *fail-closed* para envelopes `.zkagent`.
pub trait ZkAgentVerifier: Send + Sync {
    /// Verifica um [`ZkAgentPackage`] já desserializado contra a [`ZkAgentTrustPolicy`].
    fn verify_package(
        &self,
        package: &ZkAgentPackage,
        policy: &ZkAgentTrustPolicy,
    ) -> Result<ZkAgentVerificationReport, ZkAgentError>;

    /// Decodifica e verifica os bytes enquadrados de um arquivo `.zkagent`.
    fn verify_bytes(
        &self,
        bytes: &[u8],
        policy: &ZkAgentTrustPolicy,
    ) -> Result<ZkAgentVerificationReport, ZkAgentError>;
}

fn is_zero_digest(digest: &[u8; 32]) -> bool {
    bool::from(digest.ct_eq(&[0u8; 32]))
}

fn ct_eq_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

fn require_non_empty_str(value: &str, field: &'static str) -> Result<(), ZkAgentError> {
    if value.trim().is_empty() {
        return Err(ZkAgentError::EmptyField { field });
    }
    Ok(())
}

fn require_non_zero_digest(digest: &[u8; 32], field: &'static str) -> Result<(), ZkAgentError> {
    if is_zero_digest(digest) {
        return Err(ZkAgentError::ZeroDigest { field });
    }
    Ok(())
}

fn hash_length_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Deriva deterministicamente o `receipt_id` (32 bytes BLAKE3) de um recibo AFiR v2
/// vinculando o payload canônico enquadrado (`AFIR:RECEIPT:v2:`) e a assinatura ML-DSA-65.
pub fn compute_afir_receipt_id(receipt: &AfirV2Receipt) -> Result<[u8; 32], ZkAgentError> {
    let payload = receipt.compute_signing_payload()?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(ZKAGENT_RECEIPT_ID_DOMAIN);
    hash_length_prefixed(&mut hasher, &payload);
    hash_length_prefixed(&mut hasher, &receipt.signature);
    Ok(*hasher.finalize().as_bytes())
}

/// Constrói o payload canônico da folha `AKG-MMR-v2` vinculada ao recibo AFiR v2.
pub fn compute_afir_mmr_leaf_payload(receipt_id: &[u8; 32], receipt: &AfirV2Receipt) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ZKAGENT_MMR_LEAF_DOMAIN.len() + 32 * 4);
    buf.extend_from_slice(ZKAGENT_MMR_LEAF_DOMAIN);
    buf.extend_from_slice(receipt_id);
    buf.extend_from_slice(&receipt.input_digest);
    buf.extend_from_slice(&receipt.output_digest);
    buf.extend_from_slice(&receipt.inference_root);
    buf
}

/// Calcula o digest BLAKE3 de 32 bytes da folha AFiR a ser anexado em `arkhe_mmr::Mmr`.
pub fn compute_afir_mmr_leaf_digest(receipt_id: &[u8; 32], receipt: &AfirV2Receipt) -> [u8; 32] {
    let payload = compute_afir_mmr_leaf_payload(receipt_id, receipt);
    *blake3::hash(&payload).as_bytes()
}

/// Calcula o digest canônico (`public_inputs_digest`) da declaração pública provada pelo SNARK,
/// vinculando metadados da execução, compromissos IO, `receipt_id`, `mmr_root`, `inference_root`,
/// esquema SNARK e chave de verificação.
#[allow(clippy::too_many_arguments)]
pub fn compute_zkagent_statement_digest(
    metadata: &AgentExecutionMetadata,
    io_commitments: &AgentIoCommitments,
    receipt_id: &[u8; 32],
    mmr_root: &[u8; 32],
    inference_root: &[u8; 32],
    scheme: SnarkScheme,
    verifying_key_id: &str,
    verifying_key_digest: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ZKAGENT_STATEMENT_DOMAIN);
    hasher.update(&[ZKAGENT_FORMAT_VERSION]);
    hash_length_prefixed(&mut hasher, metadata.agent_id.as_bytes());
    hash_length_prefixed(&mut hasher, metadata.session_id.as_bytes());
    hasher.update(&metadata.sequence_number.to_be_bytes());
    hash_length_prefixed(&mut hasher, metadata.model_weights_cid.as_bytes());
    hasher.update(&metadata.executed_at_unix_secs.to_be_bytes());
    hasher.update(&metadata.policy_digest);
    hasher.update(&metadata.trace_digest);
    hasher.update(&io_commitments.input_digest);
    hasher.update(&io_commitments.output_digest);
    hasher.update(&io_commitments.state_before_digest);
    hasher.update(&io_commitments.state_after_digest);
    hasher.update(receipt_id);
    hasher.update(mmr_root);
    hasher.update(inference_root);
    hash_length_prefixed(&mut hasher, scheme.as_str().as_bytes());
    hash_length_prefixed(&mut hasher, verifying_key_id.as_bytes());
    hasher.update(verifying_key_digest);
    *hasher.finalize().as_bytes()
}

/// Codifica um [`ZkAgentPackage`] no formato binário enquadrado `.zkagent`
/// (`ARKHE:ZKAGENT:v1` + JSON canônico), impondo o limite [`ZKAGENT_ENVELOPE_MAX_BYTES`].
pub fn encode_zkagent_bytes(package: &ZkAgentPackage) -> Result<Vec<u8>, ZkAgentError> {
    let json = serde_json::to_vec(package).map_err(|err| ZkAgentError::MalformedEnvelope {
        reason: format!("falha ao serializar pacote `.zkagent`: {err}"),
    })?;
    let total_len = ZKAGENT_MAGIC.len() + json.len();
    if total_len > ZKAGENT_ENVELOPE_MAX_BYTES {
        return Err(ZkAgentError::EnvelopeTooLarge {
            len: total_len,
            max: ZKAGENT_ENVELOPE_MAX_BYTES,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(ZKAGENT_MAGIC);
    out.extend_from_slice(&json);
    Ok(out)
}

/// Chaves canônicas exatas aceitas em `afir_mmr.mmr_inclusion_proof` (`arkhe_mmr::InclusionProof`).
const MMR_INCLUSION_PROOF_EXACT_KEYS: [&str; 5] = [
    "profile",
    "leaf_index",
    "total_leaves",
    "hashes",
    "directions",
];

fn validate_mmr_inclusion_proof_exact_keys(raw: &serde_json::Value) -> Result<(), ZkAgentError> {
    let proof_obj = raw
        .get("afir_mmr")
        .and_then(serde_json::Value::as_object)
        .and_then(|afir_mmr| afir_mmr.get("mmr_inclusion_proof"))
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| ZkAgentError::MalformedEnvelope {
            reason: "FAIL_CLOSED: `afir_mmr.mmr_inclusion_proof` ausente ou inválido".to_string(),
        })?;

    for key in proof_obj.keys() {
        if !MMR_INCLUSION_PROOF_EXACT_KEYS.contains(&key.as_str()) {
            return Err(ZkAgentError::MalformedEnvelope {
                reason: format!(
                    "FAIL_CLOSED: campo desconhecido `{key}` em `afir_mmr.mmr_inclusion_proof`"
                ),
            });
        }
    }
    for required in MMR_INCLUSION_PROOF_EXACT_KEYS {
        if !proof_obj.contains_key(required) {
            return Err(ZkAgentError::MalformedEnvelope {
                reason: format!(
                    "FAIL_CLOSED: campo obrigatório `{required}` ausente em `afir_mmr.mmr_inclusion_proof`"
                ),
            });
        }
    }
    Ok(())
}

/// Decodifica um envelope binário `.zkagent`, validando o limite de tamanho, o cabeçalho mágico
/// e o conjunto exato de chaves de `afir_mmr.mmr_inclusion_proof`.
pub fn decode_zkagent_bytes(bytes: &[u8]) -> Result<ZkAgentPackage, ZkAgentError> {
    if bytes.len() > ZKAGENT_ENVELOPE_MAX_BYTES {
        return Err(ZkAgentError::EnvelopeTooLarge {
            len: bytes.len(),
            max: ZKAGENT_ENVELOPE_MAX_BYTES,
        });
    }
    if !bytes.starts_with(ZKAGENT_MAGIC) {
        return Err(ZkAgentError::InvalidMagic);
    }
    let json_bytes = &bytes[ZKAGENT_MAGIC.len()..];
    let raw = crate::parse_json_value_no_duplicate_keys(json_bytes).map_err(|err| {
        ZkAgentError::MalformedEnvelope {
            reason: format!("falha ao desserializar pacote `.zkagent`: {err}"),
        }
    })?;
    validate_mmr_inclusion_proof_exact_keys(&raw)?;
    let package: ZkAgentPackage =
        serde_json::from_value(raw).map_err(|err| ZkAgentError::MalformedEnvelope {
            reason: format!("falha ao desserializar pacote `.zkagent`: {err}"),
        })?;
    Ok(package)
}

fn validate_metadata_and_io(
    metadata: &AgentExecutionMetadata,
    io_commitments: &AgentIoCommitments,
    afir_receipt: &AfirV2Receipt,
) -> Result<(), ZkAgentError> {
    require_non_empty_str(&metadata.agent_id, "agent_id")?;
    require_non_empty_str(&metadata.session_id, "session_id")?;
    require_non_empty_str(&metadata.model_weights_cid, "model_weights_cid")?;
    if metadata.executed_at_unix_secs == 0 {
        return Err(ZkAgentError::ZeroTimestamp);
    }
    require_non_zero_digest(&metadata.policy_digest, "policy_digest")?;
    require_non_zero_digest(&metadata.trace_digest, "trace_digest")?;

    require_non_zero_digest(&io_commitments.input_digest, "input_digest")?;
    require_non_zero_digest(&io_commitments.output_digest, "output_digest")?;
    require_non_zero_digest(&io_commitments.state_before_digest, "state_before_digest")?;
    require_non_zero_digest(&io_commitments.state_after_digest, "state_after_digest")?;
    require_non_zero_digest(&afir_receipt.inference_root, "afir_receipt.inference_root")?;

    if metadata.session_id != afir_receipt.session_id {
        return Err(ZkAgentError::MetadataAfirMismatch {
            field: "session_id",
        });
    }
    if metadata.sequence_number != afir_receipt.sequence_number {
        return Err(ZkAgentError::MetadataAfirMismatch {
            field: "sequence_number",
        });
    }
    if metadata.model_weights_cid != afir_receipt.model_weights_cid {
        return Err(ZkAgentError::MetadataAfirMismatch {
            field: "model_weights_cid",
        });
    }
    if metadata.executed_at_unix_secs != afir_receipt.timestamp {
        return Err(ZkAgentError::MetadataAfirMismatch {
            field: "executed_at_unix_secs",
        });
    }
    if !ct_eq_digest(&io_commitments.input_digest, &afir_receipt.input_digest) {
        return Err(ZkAgentError::IoCommitmentAfirMismatch {
            field: "input_digest",
        });
    }
    if !ct_eq_digest(&io_commitments.output_digest, &afir_receipt.output_digest) {
        return Err(ZkAgentError::IoCommitmentAfirMismatch {
            field: "output_digest",
        });
    }
    Ok(())
}

/// Empacotador determinístico de envelopes `.zkagent` integrados à camada AFiR/MMR existente.
pub struct ZkAgentPackager;

impl ZkAgentPackager {
    /// Anexa a folha canônica do recibo AFiR v2 em uma árvore `AKG-MMR-v2` existente e constrói
    /// um [`ZkAgentPackage`] estruturalmente válido.
    #[allow(clippy::too_many_arguments)]
    pub fn package_with_mmr(
        metadata: AgentExecutionMetadata,
        io_commitments: AgentIoCommitments,
        afir_receipt: AfirV2Receipt,
        mmr: &mut Mmr,
        scheme: SnarkScheme,
        verifying_key_id: String,
        verifying_key_digest: [u8; 32],
        proof_bytes: Vec<u8>,
    ) -> Result<ZkAgentPackage, ZkAgentError> {
        validate_metadata_and_io(&metadata, &io_commitments, &afir_receipt)?;
        let receipt_id = compute_afir_receipt_id(&afir_receipt)?;
        let leaf_digest = compute_afir_mmr_leaf_digest(&receipt_id, &afir_receipt);
        let leaf_index = mmr.append(leaf_digest);
        let mmr_root = mmr.root();
        let mmr_inclusion_proof = mmr.generate_proof(leaf_index as usize)?;

        Self::package_with_existing_proof(
            metadata,
            io_commitments,
            afir_receipt,
            mmr_root,
            mmr_inclusion_proof,
            scheme,
            verifying_key_id,
            verifying_key_digest,
            proof_bytes,
        )
    }

    /// Constrói um [`ZkAgentPackage`] reutilizando uma raiz e prova de inclusão `AKG-MMR-v2`
    /// já emitidas, validando previamente o vínculo estrutural e de inclusão MMR.
    #[allow(clippy::too_many_arguments)]
    pub fn package_with_existing_proof(
        metadata: AgentExecutionMetadata,
        io_commitments: AgentIoCommitments,
        afir_receipt: AfirV2Receipt,
        mmr_root: [u8; 32],
        mmr_inclusion_proof: InclusionProof,
        scheme: SnarkScheme,
        verifying_key_id: String,
        verifying_key_digest: [u8; 32],
        proof_bytes: Vec<u8>,
    ) -> Result<ZkAgentPackage, ZkAgentError> {
        validate_metadata_and_io(&metadata, &io_commitments, &afir_receipt)?;
        require_non_empty_str(&verifying_key_id, "verifying_key_id")?;
        require_non_zero_digest(&verifying_key_digest, "verifying_key_digest")?;
        require_non_zero_digest(&mmr_root, "mmr_root")?;

        if proof_bytes.is_empty() {
            return Err(ZkAgentError::EmptySnarkProof);
        }
        if proof_bytes.len() > ZKAGENT_MAX_PROOF_BYTES {
            return Err(ZkAgentError::SnarkProofTooLarge {
                len: proof_bytes.len(),
                max: ZKAGENT_MAX_PROOF_BYTES,
            });
        }

        let receipt_id = compute_afir_receipt_id(&afir_receipt)?;
        let leaf_digest = compute_afir_mmr_leaf_digest(&receipt_id, &afir_receipt);
        let mmr_leaf_hash = mmr::leaf_hash(&leaf_digest);
        mmr::verify_inclusion_proof_checked(&leaf_digest, &mmr_inclusion_proof, &mmr_root)?;

        let public_inputs_digest = compute_zkagent_statement_digest(
            &metadata,
            &io_commitments,
            &receipt_id,
            &mmr_root,
            &afir_receipt.inference_root,
            scheme,
            &verifying_key_id,
            &verifying_key_digest,
        );

        Ok(ZkAgentPackage {
            schema: ZKAGENT_ENVELOPE_SCHEMA.to_string(),
            version: ZKAGENT_FORMAT_VERSION,
            metadata,
            io_commitments,
            afir_mmr: AfirMmrBinding {
                receipt_id,
                afir_receipt,
                mmr_root,
                mmr_leaf_hash,
                mmr_inclusion_proof,
            },
            snark: SnarkProofEnvelope {
                scheme: scheme.as_str().to_string(),
                verifying_key_id,
                verifying_key_digest,
                public_inputs_digest,
                proof_bytes,
            },
        })
    }
}

/// Backend SNARK padrão estritamente *fail-closed*: rejeita toda prova enquanto um
/// verificador criptográfico SNARK real não for injetado explicitamente.
#[derive(Clone, Copy, Debug, Default)]
pub struct FailClosedSnarkVerifier;

impl SnarkProofVerifier for FailClosedSnarkVerifier {
    fn verify_snark_proof(
        &self,
        scheme: SnarkScheme,
        _verifying_key_id: &str,
        _verifying_key_digest: &[u8; 32],
        _public_inputs_digest: &[u8; 32],
        proof_bytes: &[u8],
    ) -> Result<(), ZkAgentError> {
        if proof_bytes.is_empty() {
            return Err(ZkAgentError::EmptySnarkProof);
        }
        Err(ZkAgentError::SnarkVerificationFailed {
            reason: format!(
                "nenhum backend criptográfico SNARK configurado para o esquema `{}` (fail-closed)",
                scheme.as_str()
            ),
        })
    }
}

/// Verificador determinístico *fail-closed* de envelopes `.zkagent`, integrado diretamente
/// ao verificador AFiR v2 ([`crate::afir`]), ao verificador `AKG-MMR-v2` ([`crate::mmr`]) e
/// a um backend [`SnarkProofVerifier`].
#[derive(Clone, Debug)]
pub struct DeterministicZkAgentVerifier<S: SnarkProofVerifier> {
    snark_verifier: S,
}

impl<S: SnarkProofVerifier> DeterministicZkAgentVerifier<S> {
    /// Cria um verificador `.zkagent` com o backend criptográfico SNARK informado.
    pub fn new(snark_verifier: S) -> Self {
        Self { snark_verifier }
    }
}

impl DeterministicZkAgentVerifier<FailClosedSnarkVerifier> {
    /// Cria o verificador padrão estritamente *fail-closed* (recusa provas sem backend SNARK real).
    pub fn fail_closed() -> Self {
        Self::new(FailClosedSnarkVerifier)
    }
}

fn validate_trust_policy(policy: &ZkAgentTrustPolicy) -> Result<(), ZkAgentError> {
    if policy.trusted_afir_public_keys.is_empty() {
        return Err(ZkAgentError::EmptyTrustPolicy {
            field: "trusted_afir_public_keys",
        });
    }
    if policy.allowed_schemes.is_empty() {
        return Err(ZkAgentError::EmptyTrustPolicy {
            field: "allowed_schemes",
        });
    }
    if policy.trusted_verifying_keys.is_empty() {
        return Err(ZkAgentError::EmptyTrustPolicy {
            field: "trusted_verifying_keys",
        });
    }
    for pinned in &policy.trusted_verifying_keys {
        require_non_empty_str(&pinned.verifying_key_id, "trusted_verifying_keys.id")?;
        require_non_zero_digest(
            &pinned.verifying_key_digest,
            "trusted_verifying_keys.digest",
        )?;
    }
    if let Some(expected_root) = policy.expected_mmr_root {
        require_non_zero_digest(&expected_root, "expected_mmr_root")?;
    }
    Ok(())
}

impl<S: SnarkProofVerifier> ZkAgentVerifier for DeterministicZkAgentVerifier<S> {
    fn verify_package(
        &self,
        package: &ZkAgentPackage,
        policy: &ZkAgentTrustPolicy,
    ) -> Result<ZkAgentVerificationReport, ZkAgentError> {
        if package.schema != ZKAGENT_ENVELOPE_SCHEMA {
            return Err(ZkAgentError::UnsupportedSchema {
                expected: ZKAGENT_ENVELOPE_SCHEMA,
                actual: package.schema.clone(),
            });
        }
        if package.version != ZKAGENT_FORMAT_VERSION {
            return Err(ZkAgentError::UnsupportedVersion {
                expected: ZKAGENT_FORMAT_VERSION,
                actual: package.version,
            });
        }

        validate_trust_policy(policy)?;

        // 1. Integridade estrutural e ausência de campos vazios/zerados.
        validate_metadata_and_io(
            &package.metadata,
            &package.io_commitments,
            &package.afir_mmr.afir_receipt,
        )?;
        require_non_zero_digest(&package.afir_mmr.receipt_id, "receipt_id")?;
        require_non_zero_digest(&package.afir_mmr.mmr_root, "mmr_root")?;
        require_non_zero_digest(&package.afir_mmr.mmr_leaf_hash, "mmr_leaf_hash")?;
        require_non_empty_str(&package.snark.scheme, "snark.scheme")?;
        require_non_empty_str(&package.snark.verifying_key_id, "snark.verifying_key_id")?;
        require_non_zero_digest(
            &package.snark.verifying_key_digest,
            "snark.verifying_key_digest",
        )?;
        require_non_zero_digest(
            &package.snark.public_inputs_digest,
            "snark.public_inputs_digest",
        )?;

        if package.snark.proof_bytes.is_empty() {
            return Err(ZkAgentError::EmptySnarkProof);
        }
        if package.snark.proof_bytes.len() > ZKAGENT_MAX_PROOF_BYTES {
            return Err(ZkAgentError::SnarkProofTooLarge {
                len: package.snark.proof_bytes.len(),
                max: ZKAGENT_MAX_PROOF_BYTES,
            });
        }

        // 2. Verificação criptográfica do recibo AFiR v2 (ML-DSA-65 / NIST FIPS 204) sem duplicação.
        let trusted_keys: Vec<&[u8]> = policy
            .trusted_afir_public_keys
            .iter()
            .map(Vec::as_slice)
            .collect();
        afir::verify(&package.afir_mmr.afir_receipt, &trusted_keys)?;

        // 3. Vínculo criptográfico obrigatório ao `receipt_id` canônico do recibo AFiR v2.
        let expected_receipt_id = compute_afir_receipt_id(&package.afir_mmr.afir_receipt)?;
        if !ct_eq_digest(&package.afir_mmr.receipt_id, &expected_receipt_id) {
            return Err(ZkAgentError::ReceiptIdMismatch);
        }

        // 4. Vínculo e inclusão verificada na árvore `AKG-MMR-v2` (reutilizando `crate::mmr`).
        if let Some(expected_root) = policy.expected_mmr_root {
            if !ct_eq_digest(&package.afir_mmr.mmr_root, &expected_root) {
                return Err(ZkAgentError::MmrRootMismatch);
            }
        }
        let leaf_digest = compute_afir_mmr_leaf_digest(
            &package.afir_mmr.receipt_id,
            &package.afir_mmr.afir_receipt,
        );
        let expected_leaf_hash = mmr::leaf_hash(&leaf_digest);
        if !ct_eq_digest(&package.afir_mmr.mmr_leaf_hash, &expected_leaf_hash) {
            return Err(ZkAgentError::MmrLeafHashMismatch);
        }
        mmr::verify_inclusion_proof_checked(
            &leaf_digest,
            &package.afir_mmr.mmr_inclusion_proof,
            &package.afir_mmr.mmr_root,
        )?;

        // 5. Validação do esquema SNARK e fixação da chave de verificação na política.
        let scheme = SnarkScheme::parse(&package.snark.scheme)?;
        if !policy.allowed_schemes.contains(&scheme) {
            return Err(ZkAgentError::DisallowedSnarkScheme {
                scheme: scheme.as_str().to_string(),
            });
        }
        let pinned_vk = policy
            .trusted_verifying_keys
            .iter()
            .find(|vk| vk.verifying_key_id == package.snark.verifying_key_id && vk.scheme == scheme)
            .ok_or_else(|| ZkAgentError::UntrustedVerifyingKey {
                verifying_key_id: package.snark.verifying_key_id.clone(),
            })?;
        if !ct_eq_digest(
            &package.snark.verifying_key_digest,
            &pinned_vk.verifying_key_digest,
        ) {
            return Err(ZkAgentError::VerifyingKeyDigestMismatch);
        }

        // 6. Verificação do digest canônico das entradas públicas vinculando AFiR + MMR + IO + metadados.
        let expected_public_inputs = compute_zkagent_statement_digest(
            &package.metadata,
            &package.io_commitments,
            &package.afir_mmr.receipt_id,
            &package.afir_mmr.mmr_root,
            &package.afir_mmr.afir_receipt.inference_root,
            scheme,
            &package.snark.verifying_key_id,
            &package.snark.verifying_key_digest,
        );
        if !ct_eq_digest(&package.snark.public_inputs_digest, &expected_public_inputs) {
            return Err(ZkAgentError::PublicInputsDigestMismatch);
        }

        // 7. Verificação criptográfica determinística da prova SNARK.
        self.snark_verifier.verify_snark_proof(
            scheme,
            &package.snark.verifying_key_id,
            &package.snark.verifying_key_digest,
            &package.snark.public_inputs_digest,
            &package.snark.proof_bytes,
        )?;

        Ok(ZkAgentVerificationReport {
            version: package.version,
            agent_id: package.metadata.agent_id.clone(),
            session_id: package.metadata.session_id.clone(),
            receipt_id: package.afir_mmr.receipt_id,
            mmr_root: package.afir_mmr.mmr_root,
            mmr_leaf_index: package.afir_mmr.mmr_inclusion_proof.leaf_index,
            scheme,
            verifying_key_id: package.snark.verifying_key_id.clone(),
            public_inputs_digest: package.snark.public_inputs_digest,
        })
    }

    fn verify_bytes(
        &self,
        bytes: &[u8],
        policy: &ZkAgentTrustPolicy,
    ) -> Result<ZkAgentVerificationReport, ZkAgentError> {
        let package = decode_zkagent_bytes(bytes)?;
        self.verify_package(&package, policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afir::AFIR_RECEIPT_VERSION;
    use crate::mmr::Mmr;
    use serde::de::DeserializeOwned;

    fn sample_metadata() -> AgentExecutionMetadata {
        AgentExecutionMetadata {
            agent_id: "agent-fiduciario-01".to_string(),
            session_id: "sess-cross-lang-001".to_string(),
            sequence_number: 7,
            model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                .to_string(),
            executed_at_unix_secs: 1_800_000_000,
            policy_digest: [0x11; 32],
            trace_digest: [0x22; 32],
        }
    }

    fn sample_io_commitments() -> AgentIoCommitments {
        AgentIoCommitments {
            input_digest: [0x33; 32],
            output_digest: [0x44; 32],
            state_before_digest: [0x55; 32],
            state_after_digest: [0x66; 32],
        }
    }

    fn sample_afir_mmr_binding() -> AfirMmrBinding {
        let receipt = AfirV2Receipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-cross-lang-001".to_string(),
            sequence_number: 7,
            timestamp: 1_800_000_000,
            nonce: [0xA7; 16],
            model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
                .to_string(),
            input_digest: [0x33; 32],
            output_digest: [0x44; 32],
            inference_root: [0x99; 32],
            signer_public_key: vec![0x01; 32],
            signature: vec![0x02; 64],
        };
        let mut mmr = Mmr::new();
        let leaf_idx = mmr.append([0x77; 32]);
        let mmr_root = mmr.root();
        let mmr_inclusion_proof = mmr
            .generate_proof(leaf_idx as usize)
            .expect("prova MMR de teste");
        AfirMmrBinding {
            receipt_id: [0x77; 32],
            afir_receipt: receipt,
            mmr_root,
            mmr_leaf_hash: mmr::leaf_hash(&[0x77; 32]),
            mmr_inclusion_proof,
        }
    }

    fn sample_snark_envelope() -> SnarkProofEnvelope {
        SnarkProofEnvelope {
            scheme: PROOF_SCHEME_BN254_GROTH16.to_string(),
            verifying_key_id: "vk:bn254:groth16:agent-exec:v1".to_string(),
            verifying_key_digest: [0xAA; 32],
            public_inputs_digest: [0xBB; 32],
            proof_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
    }

    fn assert_rejects_unknown_field<T: Serialize + DeserializeOwned>(value: &T, label: &str) {
        let mut json = serde_json::to_value(value).expect("serializar fixture válida");
        json.as_object_mut()
            .expect("fixture deve serializar como objeto JSON")
            .insert(
                "campo_desconhecido_f01".to_string(),
                serde_json::Value::Bool(true),
            );
        let res = serde_json::from_value::<T>(json);
        assert!(
            res.is_err(),
            "FAIL_CLOSED: `{label}` aceitou campo desconhecido (ausência de #[serde(deny_unknown_fields)])"
        );
    }

    /// Teste de guarda F0.1: falha imediatamente se `#[serde(deny_unknown_fields)]` for removido
    /// de qualquer uma das 7 structs desserializadas de `zkagent.rs`.
    #[test]
    fn zkagent_rejects_unknown_fields_fail_closed() {
        let metadata = sample_metadata();
        let io_commitments = sample_io_commitments();
        let afir_mmr = sample_afir_mmr_binding();
        let snark = sample_snark_envelope();
        let package = ZkAgentPackage {
            schema: ZKAGENT_ENVELOPE_SCHEMA.to_string(),
            version: ZKAGENT_FORMAT_VERSION,
            metadata: metadata.clone(),
            io_commitments: io_commitments.clone(),
            afir_mmr: afir_mmr.clone(),
            snark: snark.clone(),
        };
        let pinned_vk = PinnedVerifyingKey {
            verifying_key_id: "vk:bn254:groth16:agent-exec:v1".to_string(),
            scheme: SnarkScheme::Bn254Groth16,
            verifying_key_digest: [0xAA; 32],
        };
        let trust_policy = ZkAgentTrustPolicy {
            trusted_afir_public_keys: vec![vec![0x01; 32]],
            allowed_schemes: vec![SnarkScheme::Bn254Groth16],
            trusted_verifying_keys: vec![pinned_vk.clone()],
            expected_mmr_root: Some(afir_mmr.mmr_root),
        };

        assert_rejects_unknown_field(&metadata, "AgentExecutionMetadata");
        assert_rejects_unknown_field(&io_commitments, "AgentIoCommitments");
        assert_rejects_unknown_field(&afir_mmr.afir_receipt, "AfirV2Receipt");
        assert_rejects_unknown_field(&afir_mmr, "AfirMmrBinding");
        assert_rejects_unknown_field(&afir_mmr.afir_receipt, "AfirV2Receipt");
        assert_rejects_unknown_field(&afir_mmr.mmr_inclusion_proof, "InclusionProof");
        assert_rejects_unknown_field(&snark, "SnarkProofEnvelope");
        assert_rejects_unknown_field(&package, "ZkAgentPackage");
        assert_rejects_unknown_field(&pinned_vk, "PinnedVerifyingKey");
        assert_rejects_unknown_field(&trust_policy, "ZkAgentTrustPolicy");

        // Também valida rejeição fail-closed via decodificador binário `decode_zkagent_bytes`
        // no envelope raiz e nos subobjetos aninhados `afir_mmr.afir_receipt` e
        // `afir_mmr.mmr_inclusion_proof`.
        let mut pkg_json = serde_json::to_value(&package).expect("serializar ZkAgentPackage");
        pkg_json
            .as_object_mut()
            .expect("objeto JSON")
            .insert("campo_extra_wire".to_string(), serde_json::json!(123));
        let mut wire = ZKAGENT_MAGIC.to_vec();
        wire.extend_from_slice(&serde_json::to_vec(&pkg_json).expect("json bytes"));
        assert!(matches!(
            decode_zkagent_bytes(&wire),
            Err(ZkAgentError::MalformedEnvelope { .. })
        ));

        // Campo desconhecido em `afir_mmr.afir_receipt` deve ser rejeitado em `decode_zkagent_bytes`.
        let mut nested_afir_json =
            serde_json::to_value(&package).expect("serializar ZkAgentPackage");
        nested_afir_json["afir_mmr"]["afir_receipt"]
            .as_object_mut()
            .expect("objeto afir_receipt")
            .insert("campo_extra_afir_f01".to_string(), serde_json::json!(true));
        let mut nested_afir_wire = ZKAGENT_MAGIC.to_vec();
        nested_afir_wire
            .extend_from_slice(&serde_json::to_vec(&nested_afir_json).expect("json bytes"));
        assert!(matches!(
            decode_zkagent_bytes(&nested_afir_wire),
            Err(ZkAgentError::MalformedEnvelope { .. })
        ));

        // Campo desconhecido em `afir_mmr.mmr_inclusion_proof` deve ser rejeitado em `decode_zkagent_bytes`.
        let mut nested_mmr_json =
            serde_json::to_value(&package).expect("serializar ZkAgentPackage");
        nested_mmr_json["afir_mmr"]["mmr_inclusion_proof"]
            .as_object_mut()
            .expect("objeto mmr_inclusion_proof")
            .insert("campo_extra_mmr_f01".to_string(), serde_json::json!(true));
        let mut nested_mmr_wire = ZKAGENT_MAGIC.to_vec();
        nested_mmr_wire
            .extend_from_slice(&serde_json::to_vec(&nested_mmr_json).expect("json bytes"));
        assert!(matches!(
            decode_zkagent_bytes(&nested_mmr_wire),
            Err(ZkAgentError::MalformedEnvelope { .. })
        ));
    }

    /// Vetor canônico cross-language compartilhado com `python/arkhe-attestation/tests/test_zkagent.py`.
    #[test]
    fn zkagent_statement_digest_matches_cross_language_golden_vector() {
        let metadata = sample_metadata();
        let io_commitments = sample_io_commitments();
        let digest = compute_zkagent_statement_digest(
            &metadata,
            &io_commitments,
            &[0x77; 32],
            &[0x88; 32],
            &[0x99; 32],
            SnarkScheme::Bn254Groth16,
            "vk:bn254:groth16:agent-exec:v1",
            &[0xAA; 32],
        );
        assert_eq!(
            hex::encode(digest),
            "c19d0f128f465d7ddd93a712da49aff9edea90dfdfbc999132693a02e52af64d"
        );
    }
}
