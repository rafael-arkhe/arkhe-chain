//! Contrato verificável `.zkagent` para empacotamento de provas SNARK de execução
//! de agente integradas aos recibos AFiR v2 ([`crate::afir`]) e provas de inclusão
//! `AKG-MMR-v2` ([`crate::mmr`]).
//!
//! Este módulo reutiliza diretamente a camada canônica de recibos AFiR v2 (ML-DSA-65 /
//! NIST FIPS 204) e a camada canônica `AKG-MMR-v2` (BLAKE3), sem duplicá-las, impondo
//! validação estritamente *fail-closed* sobre integridade estrutural, vínculo com
//! `receipt_id` / raiz MMR e verificação determinística da prova SNARK.

use crate::afir::{AfirError, AfirV2Receipt};
use crate::mmr::{InclusionProof, MmrError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versão canônica do formato de envelope `.zkagent`.
pub const ZKAGENT_FORMAT_VERSION: u8 = 1;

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

/// Identificador canônico do esquema Groth16 sobre BN254.
pub const SNARK_SCHEME_GROTH16_BN254: &str = "groth16-bn254";

/// Identificador canônico do esquema PLONK sobre BN254.
pub const SNARK_SCHEME_PLONK_BN254: &str = "plonk-bn254";

/// Identificador canônico do esquema transparente Halo2-IPA sobre curvas Pasta.
pub const SNARK_SCHEME_HALO2_IPA: &str = "halo2-ipa";

/// Identificador canônico do esquema Halo2-KZG sobre BN256.
pub const SNARK_SCHEME_HALO2_KZG: &str = "halo2-kzg";

/// Esquemas SNARK canônicos suportados pelo contrato `.zkagent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnarkScheme {
    /// Groth16 sobre curva BN254.
    Groth16Bn254,
    /// PLONK sobre curva BN254.
    PlonkBn254,
    /// Halo2-IPA transparente sobre curvas Pasta.
    Halo2Ipa,
    /// Halo2-KZG sobre curva BN256.
    Halo2Kzg,
}

impl SnarkScheme {
    /// Retorna o identificador textual canônico do esquema SNARK.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Groth16Bn254 => SNARK_SCHEME_GROTH16_BN254,
            Self::PlonkBn254 => SNARK_SCHEME_PLONK_BN254,
            Self::Halo2Ipa => SNARK_SCHEME_HALO2_IPA,
            Self::Halo2Kzg => SNARK_SCHEME_HALO2_KZG,
        }
    }

    /// Converte uma string de esquema em [`SnarkScheme`], falhando fechado para valores desconhecidos.
    pub fn parse(raw: &str) -> Result<Self, ZkAgentError> {
        match raw {
            SNARK_SCHEME_GROTH16_BN254 => Ok(Self::Groth16Bn254),
            SNARK_SCHEME_PLONK_BN254 => Ok(Self::PlonkBn254),
            SNARK_SCHEME_HALO2_IPA => Ok(Self::Halo2Ipa),
            SNARK_SCHEME_HALO2_KZG => Ok(Self::Halo2Kzg),
            other => Err(ZkAgentError::UnsupportedSnarkScheme {
                scheme: other.to_string(),
            }),
        }
    }
}

/// Metadados canônicos da execução do agente vinculados ao recibo AFiR v2.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
pub struct SnarkProofEnvelope {
    /// Identificador do esquema SNARK (ex.: `groth16-bn254`, `plonk-bn254`, `halo2-ipa`).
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
pub struct ZkAgentPackage {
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
