//! Contratos, schemas e interfaces determinísticas para os formatos portáteis
//! `.rvf` (RuVector Format) e `.rvqs` (RuVector Quantized Seed).
//!
//! Todos os formatos operam em modo estritamente *fail-closed*: qualquer violação
//! de magic bytes, versão não suportada, truncamento, bytes excedentes, flags
//! desconhecidas, digest SHA-256 divergente ou ausência de evidências obrigatórias
//! (manifesto F1, recibos AFiR/MMR e verificador offline `.wasm`) resulta em rejeição.

/// Contrato do formato binário `.rvqs` (RuVector Quantized Seed) com cabeçalho fixo de 64 bytes.
pub mod rvqs {
    use serde::{Deserialize, Serialize};
    use thiserror::Error;

    /// Magic bytes canônicos do formato `.rvqs` (`b"RVQS"`).
    pub const RVQS_MAGIC: [u8; 4] = *b"RVQS";

    /// Tamanho fixo obrigatório do cabeçalho binário `.rvqs` em bytes.
    pub const RVQS_HEADER_LEN: usize = 64;

    const _: () = assert!(RVQS_HEADER_LEN == 64);

    /// Versão canônica suportada do formato `.rvqs`.
    pub const RVQS_FORMAT_VERSION: u16 = 1;

    /// Flag indicando geração determinística da semente quantizada.
    pub const RVQS_FLAG_DETERMINISTIC: u32 = 1 << 0;

    /// Flag indicando vetor/semente normalizada.
    pub const RVQS_FLAG_NORMALIZED: u32 = 1 << 1;

    /// Flag indicando vinculação explícita a um manifesto F1.
    pub const RVQS_FLAG_BOUND_TO_F1: u32 = 1 << 2;

    /// Máscara de bits conhecidos de flags `.rvqs`; bits fora desta máscara são rejeitados.
    pub const RVQS_KNOWN_FLAGS_MASK: u32 =
        RVQS_FLAG_DETERMINISTIC | RVQS_FLAG_NORMALIZED | RVQS_FLAG_BOUND_TO_F1;

    /// Limite máximo de tamanho do payload `.rvqs` (64 MiB) para proteção anti-DoS.
    pub const RVQS_MAX_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;

    /// Esquema de quantização suportado pela semente `.rvqs`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
    #[repr(u16)]
    pub enum QuantizationScheme {
        /// Quantização ternária 1.58-bit / BitLLM (`{-1, 0, +1}`).
        Ternary158Bit = 1,
        /// Quantização simétrica INT8.
        Int8Symmetric = 2,
        /// Quantização em blocos INT4.
        Int4Blockwise = 3,
        /// Quantização binária 1-bit.
        Binary1Bit = 4,
    }

    /// Cabeçalho binário fixo de 64 bytes do formato `.rvqs` (little-endian).
    ///
    /// Layout binário exato:
    /// - `[0..4]`: `magic` (`b"RVQS"`)
    /// - `[4..6]`: `version` (`u16` LE)
    /// - `[6..8]`: `quantization_scheme` (`u16` LE)
    /// - `[8..12]`: `flags` (`u32` LE)
    /// - `[12..16]`: `dimension` (`u32` LE)
    /// - `[16..24]`: `payload_len` (`u64` LE)
    /// - `[24..32]`: `seed_epoch` (`u64` LE)
    /// - `[32..64]`: `payload_sha256` (`[u8; 32]`)
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RvqsHeader {
        pub version: u16,
        pub quantization_scheme: QuantizationScheme,
        pub flags: u32,
        pub dimension: u32,
        pub payload_len: u64,
        pub seed_epoch: u64,
        pub payload_sha256: [u8; 32],
    }

    /// Representação decodificada e validada de uma semente `.rvqs`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RvqsSeed {
        pub header: RvqsHeader,
        pub payload: Vec<u8>,
    }

    /// Erros tipados *fail-closed* para codificação e validação `.rvqs`.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum RvqsError {
        #[error(
            "cabeçalho .rvqs truncado: esperado mínimo de {expected} bytes, recebido {actual}"
        )]
        TruncatedHeader { expected: usize, actual: usize },

        #[error("magic bytes .rvqs inválidos: recebido {actual:?}")]
        InvalidMagic { actual: [u8; 4] },

        #[error("versão .rvqs não suportada: esperado {expected}, recebido {actual}")]
        UnsupportedVersion { expected: u16, actual: u16 },

        #[error("esquema de quantização .rvqs não suportado: código {scheme}")]
        UnsupportedQuantizationScheme { scheme: u16 },

        #[error("flags .rvqs desconhecidas rejeitadas em modo fail-closed: flags=0x{flags:08x}, bits_desconhecidos=0x{unknown_bits:08x}")]
        UnknownFlags { flags: u32, unknown_bits: u32 },

        #[error("dimensão .rvqs deve ser maior que zero")]
        ZeroDimension,

        #[error("payload .rvqs não pode ser vazio")]
        EmptyPayload,

        #[error("payload .rvqs excede o limite máximo permitido: {actual} > {max} bytes")]
        PayloadTooLarge { actual: u64, max: u64 },

        #[error("payload .rvqs truncado: esperado {expected} bytes, recebido {actual}")]
        TruncatedPayload { expected: u64, actual: u64 },

        #[error(
            "bytes excedentes após o payload .rvqs: esperado {expected} bytes, recebido {actual}"
        )]
        TrailingBytes { expected: u64, actual: u64 },

        #[error("digest SHA-256 do payload .rvqs não pode ser composto apenas por zeros")]
        ZeroPayloadDigest,

        #[error("digest SHA-256 do payload .rvqs adulterado ou divergente")]
        PayloadDigestMismatch {
            expected: [u8; 32],
            actual: [u8; 32],
        },
    }

    /// Interface de empacotamento determinístico para sementes `.rvqs`.
    pub trait RvqsCodec {
        /// Empacota metadados e payload em bytes `.rvqs` com cabeçalho fixo de 64 bytes.
        fn encode(&self, seed: &RvqsSeed) -> Result<Vec<u8>, RvqsError>;
    }

    /// Interface de validação *fail-closed* para sementes `.rvqs`.
    pub trait RvqsValidator {
        /// Analisa e valida apenas o cabeçalho fixo de 64 bytes sem alocar o payload.
        fn parse_header(&self, bytes: &[u8]) -> Result<RvqsHeader, RvqsError>;

        /// Valida integralmente cabeçalho, tamanho exato e SHA-256 do payload `.rvqs`.
        fn verify(&self, bytes: &[u8]) -> Result<RvqsSeed, RvqsError>;
    }
}

/// Contrato do container portátil `.rvf` (RuVector Format).
#[cfg(feature = "full")]
pub mod rvf {
    use super::rvqs::{RvqsError, RvqsHeader};
    use crate::afir::{AfirError, AfirV2Receipt};
    use crate::mmr::InclusionProof;
    use serde::{Deserialize, Serialize};
    use thiserror::Error;

    /// Magic bytes canônicos do container `.rvf` (`b"RVF\0"`).
    pub const RVF_MAGIC: [u8; 4] = *b"RVF\0";

    /// Tamanho fixo do cabeçalho binário do container `.rvf` em bytes.
    pub const RVF_HEADER_LEN: usize = 48;

    const _: () = assert!(RVF_HEADER_LEN == 48);

    /// Versão canônica suportada do container `.rvf`.
    pub const RVF_FORMAT_VERSION: u16 = 1;

    /// Magic bytes canônicos de módulo WebAssembly (`\0asm`).
    pub const WASM_MAGIC: [u8; 4] = *b"\0asm";

    /// Prefixo obrigatório de schema para o manifesto F1 embarcado.
    pub const F1_MANIFEST_SCHEMA_PREFIX: &str = "arkhe.f1.";

    /// Versão padrão do schema de manifesto F1.
    pub const F1_MANIFEST_SCHEMA_VERSION: &str = "arkhe.f1.manifest.v1";

    /// Flag indicando que o verificador offline `.wasm` está embarcado no container.
    pub const RVF_FLAG_EMBEDDED_WASM: u16 = 1 << 0;

    /// Flag indicando que o container carrega uma semente `.rvqs` embarcada.
    pub const RVF_FLAG_HAS_RVQS_SEED: u16 = 1 << 1;

    /// Máscara de flags conhecidas do container `.rvf`.
    pub const RVF_KNOWN_FLAGS_MASK: u16 = RVF_FLAG_EMBEDDED_WASM | RVF_FLAG_HAS_RVQS_SEED;

    /// Limite máximo do corpo do container `.rvf` (128 MiB) para proteção anti-DoS.
    pub const RVF_MAX_BODY_BYTES: u64 = 128 * 1024 * 1024;

    /// Cabeçalho binário fixo de 48 bytes do container `.rvf` (little-endian).
    ///
    /// Layout binário exato:
    /// - `[0..4]`: `magic` (`b"RVF\0"`)
    /// - `[4..6]`: `version` (`u16` LE)
    /// - `[6..8]`: `flags` (`u16` LE)
    /// - `[8..16]`: `body_len` (`u64` LE)
    /// - `[16..48]`: `body_sha256` (`[u8; 32]`)
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RvfHeader {
        pub version: u16,
        pub flags: u16,
        pub body_len: u64,
        pub body_sha256: [u8; 32],
    }

    /// Seção obrigatória do manifesto F1 empacotado no container `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct F1ManifestSection {
        pub schema_version: String,
        pub experiment_id: String,
        pub model_id: String,
        pub artifact_digest_sha256: String,
        pub dataset_digest_sha256: String,
        pub seeds: Vec<u64>,
        pub wasm_verifier_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub mmr_root_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rvqs_seed_sha256: Option<String>,
    }

    /// Entrada de recibo de inclusão `AKG-MMR-v2` vinculada ao container `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct MmrReceiptEntry {
        pub leaf_payload_hex: String,
        pub root_hex: String,
        pub proof: InclusionProof,
    }

    /// Seção obrigatória de evidências criptográficas (AFiR v2 e/ou AKG-MMR-v2).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct EvidenceSection {
        #[serde(default)]
        pub afir_receipts: Vec<AfirV2Receipt>,
        #[serde(default)]
        pub mmr_receipts: Vec<MmrReceiptEntry>,
    }

    /// Modo de empacotamento do verificador offline `.wasm`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum WasmVerifierMode {
        /// Payload `.wasm` embarcado integralmente no container.
        Embedded,
        /// Referência externa verificada por digest SHA-256 exato.
        Reference { uri: String },
    }

    /// Descritor do verificador offline `.wasm` empacotado ou referenciado no `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct WasmVerifierDescriptor {
        pub module_id: String,
        pub abi_version: u64,
        pub wasm_sha256: String,
        pub mode: WasmVerifierMode,
    }

    /// Conteúdo completo de um container portátil `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RvfContainer {
        pub manifest: F1ManifestSection,
        pub evidence: EvidenceSection,
        pub wasm_verifier: WasmVerifierDescriptor,
        /// Bytes do módulo `.wasm` quando `wasm_verifier.mode == WasmVerifierMode::Embedded`.
        pub wasm_bytes: Vec<u8>,
        /// Bytes opcionais de uma semente `.rvqs` embarcada.
        pub rvqs_seed_bytes: Option<Vec<u8>>,
    }

    /// Política de validação *fail-closed* aplicada ao verificar um container `.rvf`.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct RvfValidationOptions {
        /// Chaves públicas ML-DSA-65 confiáveis para validação de recibos AFiR v2.
        pub trusted_afir_public_keys: Vec<Vec<u8>>,
        /// Quando verdadeiro, exige ao menos um recibo AFiR v2 válido.
        pub require_afir: bool,
        /// Quando verdadeiro, exige ao menos um recibo `AKG-MMR-v2` válido.
        pub require_mmr: bool,
        /// Quando verdadeiro, exige que o verificador `.wasm` esteja embarcado (rejeita `Reference`).
        pub require_embedded_wasm: bool,
    }

    /// Relatório determinístico produzido após verificação *fail-closed* bem-sucedida de um `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RvfVerificationReport {
        pub format_version: u16,
        pub body_sha256_hex: String,
        pub experiment_id: String,
        pub model_id: String,
        pub afir_receipts_verified: usize,
        pub mmr_receipts_verified: usize,
        pub wasm_verifier_sha256: String,
        pub wasm_embedded: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rvqs_header: Option<RvqsHeader>,
    }

    /// Erros tipados *fail-closed* para empacotamento e validação `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Error)]
    pub enum RvfError {
        #[error("cabeçalho .rvf truncado: esperado mínimo de {expected} bytes, recebido {actual}")]
        TruncatedHeader { expected: usize, actual: usize },

        #[error("magic bytes .rvf inválidos: recebido {actual:?}")]
        InvalidMagic { actual: [u8; 4] },

        #[error("versão .rvf não suportada: esperado {expected}, recebido {actual}")]
        UnsupportedVersion { expected: u16, actual: u16 },

        #[error("flags .rvf desconhecidas rejeitadas em modo fail-closed: flags=0x{flags:04x}, bits_desconhecidos=0x{unknown_bits:04x}")]
        UnknownFlags { flags: u16, unknown_bits: u16 },

        #[error("corpo .rvf excede o limite máximo permitido: {actual} > {max} bytes")]
        BodyTooLarge { actual: u64, max: u64 },

        #[error("corpo .rvf truncado: esperado {expected} bytes, recebido {actual}")]
        TruncatedBody { expected: u64, actual: u64 },

        #[error(
            "bytes excedentes no container .rvf: esperado {expected} bytes, recebido {actual}"
        )]
        TrailingBytes { expected: u64, actual: u64 },

        #[error("digest SHA-256 do corpo .rvf não pode ser composto apenas por zeros")]
        ZeroBodyDigest,

        #[error("digest SHA-256 do corpo .rvf adulterado ou divergente")]
        BodyDigestMismatch {
            expected: [u8; 32],
            actual: [u8; 32],
        },

        #[error("seção `{section}` malformada ou truncada no container .rvf")]
        MalformedSection { section: &'static str },

        #[error("falha ao deserializar seção `{section}` do container .rvf: {detail}")]
        InvalidSectionJson {
            section: &'static str,
            detail: String,
        },

        #[error("manifesto F1 inválido ou ausente: {reason}")]
        InvalidF1Manifest { reason: String },

        #[error("container .rvf sem recibos AFiR ou MMR; falhando de forma fechada")]
        MissingEvidenceReceipts,

        #[error("política exige ao menos um recibo AFiR v2 válido")]
        MissingAfirReceipt,

        #[error("política exige ao menos um recibo AKG-MMR-v2 válido")]
        MissingMmrReceipt,

        #[error("falha na verificação de recibo AFiR v2 (índice {index}): {source}")]
        InvalidAfirReceipt {
            index: usize,
            #[source]
            source: AfirError,
        },

        #[error("falha na verificação de recibo AKG-MMR-v2 (índice {index}): {reason}")]
        InvalidMmrReceipt { index: usize, reason: String },

        #[error("verificador offline .wasm inválido: {reason}")]
        InvalidWasmVerifier { reason: String },

        #[error("semente .rvqs embarcada inválida: {0}")]
        InvalidEmbeddedRvqs(#[from] RvqsError),
    }

    /// Interface de empacotamento determinístico para containers `.rvf`.
    pub trait RvfCodec {
        /// Empacota um [`RvfContainer`] em bytes determinísticos com cabeçalho e SHA-256.
        fn pack(&self, container: &RvfContainer) -> Result<Vec<u8>, RvfError>;
    }

    /// Interface de validação *fail-closed* para containers `.rvf`.
    pub trait RvfValidator {
        /// Analisa e valida o cabeçalho binário de 48 bytes de um container `.rvf`.
        fn parse_header(&self, bytes: &[u8]) -> Result<RvfHeader, RvfError>;

        /// Valida integralmente container, manifesto F1, recibos AFiR/MMR, verificador `.wasm`
        /// e semente `.rvqs` opcional.
        fn verify(
            &self,
            bytes: &[u8],
            options: &RvfValidationOptions,
        ) -> Result<RvfVerificationReport, RvfError>;
    }
}
