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

    impl QuantizationScheme {
        /// Converte um código numérico `u16` para [`QuantizationScheme`] em modo *fail-closed*.
        pub fn from_u16(code: u16) -> Result<Self, RvqsError> {
            match code {
                1 => Ok(Self::Ternary158Bit),
                2 => Ok(Self::Int8Symmetric),
                3 => Ok(Self::Int4Blockwise),
                4 => Ok(Self::Binary1Bit),
                scheme => Err(RvqsError::UnsupportedQuantizationScheme { scheme }),
            }
        }

        /// Retorna o código binário canônico `u16` do esquema de quantização.
        pub const fn as_u16(self) -> u16 {
            self as u16
        }
    }

    /// Implementação determinística padrão do codec e validador `.rvqs`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct DeterministicRvqsCodec;

    impl RvqsCodec for DeterministicRvqsCodec {
        fn encode(&self, seed: &RvqsSeed) -> Result<Vec<u8>, RvqsError> {
            pack_rvqs_seed(seed)
        }
    }

    impl RvqsValidator for DeterministicRvqsCodec {
        fn parse_header(&self, bytes: &[u8]) -> Result<RvqsHeader, RvqsError> {
            parse_rvqs_header(bytes)
        }

        fn verify(&self, bytes: &[u8]) -> Result<RvqsSeed, RvqsError> {
            verify_rvqs(bytes)
        }
    }

    fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    fn validate_header_fields(header: &RvqsHeader) -> Result<(), RvqsError> {
        if header.version != RVQS_FORMAT_VERSION {
            return Err(RvqsError::UnsupportedVersion {
                expected: RVQS_FORMAT_VERSION,
                actual: header.version,
            });
        }
        let unknown_bits = header.flags & !RVQS_KNOWN_FLAGS_MASK;
        if unknown_bits != 0 {
            return Err(RvqsError::UnknownFlags {
                flags: header.flags,
                unknown_bits,
            });
        }
        if header.dimension == 0 {
            return Err(RvqsError::ZeroDimension);
        }
        if header.payload_len == 0 {
            return Err(RvqsError::EmptyPayload);
        }
        if header.payload_len > RVQS_MAX_PAYLOAD_BYTES {
            return Err(RvqsError::PayloadTooLarge {
                actual: header.payload_len,
                max: RVQS_MAX_PAYLOAD_BYTES,
            });
        }
        if header.payload_sha256 == [0u8; 32] {
            return Err(RvqsError::ZeroPayloadDigest);
        }
        Ok(())
    }

    /// Empacota metadados e payload bruto em um artefato binário `.rvqs` com cabeçalho fixo de 64 bytes.
    pub fn pack_rvqs(
        quantization_scheme: QuantizationScheme,
        flags: u32,
        dimension: u32,
        seed_epoch: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, RvqsError> {
        let payload_len = payload.len() as u64;
        let payload_sha256 = crate::hash::sha256(payload);
        let header = RvqsHeader {
            version: RVQS_FORMAT_VERSION,
            quantization_scheme,
            flags,
            dimension,
            payload_len,
            seed_epoch,
            payload_sha256,
        };
        let seed = RvqsSeed {
            header,
            payload: payload.to_vec(),
        };
        pack_rvqs_seed(&seed)
    }

    /// Serializa um [`RvqsSeed`] validado no formato binário canônico `.rvqs`.
    pub fn pack_rvqs_seed(seed: &RvqsSeed) -> Result<Vec<u8>, RvqsError> {
        validate_header_fields(&seed.header)?;
        let actual_len = seed.payload.len() as u64;
        if actual_len < seed.header.payload_len {
            return Err(RvqsError::TruncatedPayload {
                expected: seed.header.payload_len,
                actual: actual_len,
            });
        }
        if actual_len > seed.header.payload_len {
            return Err(RvqsError::TrailingBytes {
                expected: seed.header.payload_len,
                actual: actual_len,
            });
        }
        let computed = crate::hash::sha256(&seed.payload);
        if !ct_eq_32(&computed, &seed.header.payload_sha256) {
            return Err(RvqsError::PayloadDigestMismatch {
                expected: seed.header.payload_sha256,
                actual: computed,
            });
        }

        let total_len =
            RVQS_HEADER_LEN
                .checked_add(seed.payload.len())
                .ok_or(RvqsError::PayloadTooLarge {
                    actual: actual_len,
                    max: RVQS_MAX_PAYLOAD_BYTES,
                })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&RVQS_MAGIC);
        out.extend_from_slice(&seed.header.version.to_le_bytes());
        out.extend_from_slice(&seed.header.quantization_scheme.as_u16().to_le_bytes());
        out.extend_from_slice(&seed.header.flags.to_le_bytes());
        out.extend_from_slice(&seed.header.dimension.to_le_bytes());
        out.extend_from_slice(&seed.header.payload_len.to_le_bytes());
        out.extend_from_slice(&seed.header.seed_epoch.to_le_bytes());
        out.extend_from_slice(&seed.header.payload_sha256);
        debug_assert_eq!(out.len(), RVQS_HEADER_LEN);
        out.extend_from_slice(&seed.payload);
        Ok(out)
    }

    /// Analisa e valida o cabeçalho binário fixo de 64 bytes de uma semente `.rvqs`.
    pub fn parse_rvqs_header(bytes: &[u8]) -> Result<RvqsHeader, RvqsError> {
        if bytes.len() < RVQS_HEADER_LEN {
            return Err(RvqsError::TruncatedHeader {
                expected: RVQS_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().expect("slice de 4 bytes");
        if magic != RVQS_MAGIC {
            return Err(RvqsError::InvalidMagic { actual: magic });
        }
        let version = u16::from_le_bytes(bytes[4..6].try_into().expect("slice de 2 bytes"));
        let scheme_code = u16::from_le_bytes(bytes[6..8].try_into().expect("slice de 2 bytes"));
        let quantization_scheme = QuantizationScheme::from_u16(scheme_code)?;
        let flags = u32::from_le_bytes(bytes[8..12].try_into().expect("slice de 4 bytes"));
        let dimension = u32::from_le_bytes(bytes[12..16].try_into().expect("slice de 4 bytes"));
        let payload_len = u64::from_le_bytes(bytes[16..24].try_into().expect("slice de 8 bytes"));
        let seed_epoch = u64::from_le_bytes(bytes[24..32].try_into().expect("slice de 8 bytes"));
        let payload_sha256: [u8; 32] = bytes[32..64].try_into().expect("slice de 32 bytes");

        let header = RvqsHeader {
            version,
            quantization_scheme,
            flags,
            dimension,
            payload_len,
            seed_epoch,
            payload_sha256,
        };
        validate_header_fields(&header)?;
        Ok(header)
    }

    /// Valida integralmente um artefato `.rvqs` em modo *fail-closed*:
    /// cabeçalho fixo de 64 bytes, tamanho exato sem truncamento ou bytes excedentes
    /// e verificação SHA-256 do payload.
    pub fn verify_rvqs(bytes: &[u8]) -> Result<RvqsSeed, RvqsError> {
        let header = parse_rvqs_header(bytes)?;
        let payload_slice = &bytes[RVQS_HEADER_LEN..];
        let actual_len = payload_slice.len() as u64;
        if actual_len < header.payload_len {
            return Err(RvqsError::TruncatedPayload {
                expected: header.payload_len,
                actual: actual_len,
            });
        }
        if actual_len > header.payload_len {
            return Err(RvqsError::TrailingBytes {
                expected: header.payload_len,
                actual: actual_len,
            });
        }
        let computed = crate::hash::sha256(payload_slice);
        if !ct_eq_32(&computed, &header.payload_sha256) {
            return Err(RvqsError::PayloadDigestMismatch {
                expected: header.payload_sha256,
                actual: computed,
            });
        }
        Ok(RvqsSeed {
            header,
            payload: payload_slice.to_vec(),
        })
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
    #[serde(deny_unknown_fields)]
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
    #[serde(deny_unknown_fields)]
    pub struct MmrReceiptEntry {
        pub leaf_payload_hex: String,
        pub root_hex: String,
        pub proof: InclusionProof,
    }

    /// Seção obrigatória de evidências criptográficas (AFiR v2 e/ou AKG-MMR-v2).
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct EvidenceSection {
        #[serde(default)]
        pub afir_receipts: Vec<AfirV2Receipt>,
        #[serde(default)]
        pub mmr_receipts: Vec<MmrReceiptEntry>,
    }

    /// Representação auxiliar de desserialização para `WasmVerifierMode`:
    /// força `deny_unknown_fields` também na variante `Embedded` (em Serde, variantes
    /// unitárias de enums com tag interna ignoram `deny_unknown_fields`).
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    enum WasmVerifierModeWire {
        Embedded {},
        Reference { uri: String },
    }

    impl From<WasmVerifierModeWire> for WasmVerifierMode {
        fn from(wire: WasmVerifierModeWire) -> Self {
            match wire {
                WasmVerifierModeWire::Embedded {} => Self::Embedded,
                WasmVerifierModeWire::Reference { uri } => Self::Reference { uri },
            }
        }
    }

    /// Modo de empacotamento do verificador offline `.wasm`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", from = "WasmVerifierModeWire")]
    pub enum WasmVerifierMode {
        /// Payload `.wasm` embarcado integralmente no container.
        Embedded,
        /// Referência externa verificada por digest SHA-256 exato.
        Reference { uri: String },
    }

    /// Descritor do verificador offline `.wasm` empacotado ou referenciado no `.rvf`.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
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

    const FORBIDDEN_MUTABLE_MODEL_ALIASES: &[&str] = &[
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    ];

    /// Implementação determinística padrão do codec e validador `.rvf`.
    #[derive(Debug, Clone, Copy, Default)]
    pub struct DeterministicRvfCodec;

    impl RvfCodec for DeterministicRvfCodec {
        fn pack(&self, container: &RvfContainer) -> Result<Vec<u8>, RvfError> {
            pack_rvf(container)
        }
    }

    impl RvfValidator for DeterministicRvfCodec {
        fn parse_header(&self, bytes: &[u8]) -> Result<RvfHeader, RvfError> {
            parse_rvf_header(bytes)
        }

        fn verify(
            &self,
            bytes: &[u8],
            options: &RvfValidationOptions,
        ) -> Result<RvfVerificationReport, RvfError> {
            verify_rvf(bytes, options)
        }
    }

    fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for i in 0..32 {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    fn parse_nonzero_sha256_hex(hex_str: &str, field: &str) -> Result<[u8; 32], RvfError> {
        if hex_str.len() != 64
            || !hex_str
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(RvfError::InvalidF1Manifest {
                reason: format!("campo `{field}` deve ser hexadecimal minúsculo de 64 caracteres"),
            });
        }
        let decoded = hex::decode(hex_str).map_err(|_| RvfError::InvalidF1Manifest {
            reason: format!("falha ao decodificar hexadecimal do campo `{field}`"),
        })?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| RvfError::InvalidF1Manifest {
                reason: format!("campo `{field}` deve ter exatamente 32 bytes"),
            })?;
        if arr == [0u8; 32] {
            return Err(RvfError::InvalidF1Manifest {
                reason: format!("campo `{field}` não pode ser um digest SHA-256 nulo"),
            });
        }
        Ok(arr)
    }

    fn validate_non_empty_text(value: &str, field: &str) -> Result<(), RvfError> {
        if value.trim().is_empty() || value.chars().any(char::is_control) {
            return Err(RvfError::InvalidF1Manifest {
                reason: format!(
                    "campo `{field}` não pode ser vazio nem conter caracteres de controle"
                ),
            });
        }
        Ok(())
    }

    fn validate_f1_manifest(manifest: &F1ManifestSection) -> Result<[u8; 32], RvfError> {
        if !manifest
            .schema_version
            .starts_with(F1_MANIFEST_SCHEMA_PREFIX)
            || manifest.schema_version.len() <= F1_MANIFEST_SCHEMA_PREFIX.len()
            || manifest.schema_version.chars().any(char::is_control)
        {
            return Err(RvfError::InvalidF1Manifest {
                reason: format!(
                    "schema_version deve iniciar com `{F1_MANIFEST_SCHEMA_PREFIX}`, recebido `{}`",
                    manifest.schema_version
                ),
            });
        }
        validate_non_empty_text(&manifest.experiment_id, "experiment_id")?;
        validate_non_empty_text(&manifest.model_id, "model_id")?;
        if FORBIDDEN_MUTABLE_MODEL_ALIASES
            .contains(&manifest.model_id.trim().to_ascii_lowercase().as_str())
        {
            return Err(RvfError::InvalidF1Manifest {
                reason: format!(
                    "model_id `{}` usa alias mutável proibido",
                    manifest.model_id
                ),
            });
        }
        if manifest.seeds.is_empty() {
            return Err(RvfError::InvalidF1Manifest {
                reason: "lista de seeds do manifesto F1 não pode ser vazia".into(),
            });
        }
        let _ =
            parse_nonzero_sha256_hex(&manifest.artifact_digest_sha256, "artifact_digest_sha256")?;
        let _ = parse_nonzero_sha256_hex(&manifest.dataset_digest_sha256, "dataset_digest_sha256")?;
        let wasm_digest =
            parse_nonzero_sha256_hex(&manifest.wasm_verifier_sha256, "wasm_verifier_sha256")?;
        if let Some(ref mmr_root) = manifest.mmr_root_sha256 {
            let _ = parse_nonzero_sha256_hex(mmr_root, "mmr_root_sha256")?;
        }
        if let Some(ref seed_sha) = manifest.rvqs_seed_sha256 {
            let _ = parse_nonzero_sha256_hex(seed_sha, "rvqs_seed_sha256")?;
        }
        Ok(wasm_digest)
    }

    fn validate_wasm_verifier(
        descriptor: &WasmVerifierDescriptor,
        manifest_wasm_digest: &[u8; 32],
        header_flags: u16,
        wasm_bytes: &[u8],
        require_embedded_wasm: bool,
    ) -> Result<bool, RvfError> {
        if descriptor.module_id.trim().is_empty()
            || descriptor.module_id.chars().any(char::is_control)
        {
            return Err(RvfError::InvalidWasmVerifier {
                reason: "module_id do verificador .wasm é vazio ou contém caracteres de controle"
                    .into(),
            });
        }
        if descriptor.abi_version == 0 {
            return Err(RvfError::InvalidWasmVerifier {
                reason: "abi_version do verificador .wasm deve ser maior que zero".into(),
            });
        }
        let expected_digest =
            parse_nonzero_sha256_hex(&descriptor.wasm_sha256, "wasm_verifier.wasm_sha256")
                .map_err(|e| RvfError::InvalidWasmVerifier {
                    reason: e.to_string(),
                })?;
        if !ct_eq_32(&expected_digest, manifest_wasm_digest) {
            return Err(RvfError::InvalidWasmVerifier {
                reason: "wasm_sha256 do descritor diverge do wasm_verifier_sha256 do manifesto F1"
                    .into(),
            });
        }

        let flag_embedded = (header_flags & RVF_FLAG_EMBEDDED_WASM) != 0;
        match &descriptor.mode {
            WasmVerifierMode::Embedded => {
                if !flag_embedded {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: "flag RVF_FLAG_EMBEDDED_WASM ausente para verificador embarcado"
                            .into(),
                    });
                }
                if wasm_bytes.len() < 8 || wasm_bytes[0..4] != WASM_MAGIC {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: "payload .wasm embarcado ausente ou sem magic bytes \\0asm".into(),
                    });
                }
                let actual = crate::hash::sha256(wasm_bytes);
                if !ct_eq_32(&actual, &expected_digest) {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: format!(
                            "SHA-256 do payload .wasm embarcado divergente: esperado {}, calculado {}",
                            descriptor.wasm_sha256,
                            hex::encode(actual)
                        ),
                    });
                }
                Ok(true)
            }
            WasmVerifierMode::Reference { uri } => {
                if require_embedded_wasm {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: "política exige verificador .wasm embarcado; referência externa rejeitada"
                            .into(),
                    });
                }
                if flag_embedded {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason:
                            "flag RVF_FLAG_EMBEDDED_WASM definida para verificador por referência"
                                .into(),
                    });
                }
                if !wasm_bytes.is_empty() {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: "bytes .wasm inesperados para verificador em modo referência"
                            .into(),
                    });
                }
                if uri.trim().is_empty() || uri.chars().any(char::is_control) {
                    return Err(RvfError::InvalidWasmVerifier {
                        reason: "URI de referência do verificador .wasm vazia ou inválida".into(),
                    });
                }
                Ok(false)
            }
        }
    }

    fn write_section(
        out: &mut Vec<u8>,
        section: &'static str,
        payload: &[u8],
    ) -> Result<(), RvfError> {
        let len =
            u32::try_from(payload.len()).map_err(|_| RvfError::MalformedSection { section })?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(payload);
        Ok(())
    }

    fn read_section<'a>(
        body: &'a [u8],
        offset: &mut usize,
        section: &'static str,
    ) -> Result<&'a [u8], RvfError> {
        let len_end = offset
            .checked_add(4)
            .ok_or(RvfError::MalformedSection { section })?;
        let len_bytes = body
            .get(*offset..len_end)
            .ok_or(RvfError::MalformedSection { section })?;
        let len = u32::from_le_bytes(len_bytes.try_into().expect("slice de 4 bytes")) as usize;
        *offset = len_end;

        let data_end = offset
            .checked_add(len)
            .ok_or(RvfError::MalformedSection { section })?;
        let data = body
            .get(*offset..data_end)
            .ok_or(RvfError::MalformedSection { section })?;
        *offset = data_end;
        Ok(data)
    }

    /// Empacota um [`RvfContainer`] em bytes determinísticos `.rvf` após validar
    /// estruturalmente manifesto F1, presença de recibos AFiR/MMR, verificador `.wasm`
    /// e semente `.rvqs` opcional.
    pub fn pack_rvf(container: &RvfContainer) -> Result<Vec<u8>, RvfError> {
        let manifest_wasm_digest = validate_f1_manifest(&container.manifest)?;
        if container.evidence.afir_receipts.is_empty() && container.evidence.mmr_receipts.is_empty()
        {
            return Err(RvfError::MissingEvidenceReceipts);
        }

        let mut flags = 0u16;
        if matches!(container.wasm_verifier.mode, WasmVerifierMode::Embedded) {
            flags |= RVF_FLAG_EMBEDDED_WASM;
        }
        if container.rvqs_seed_bytes.is_some() {
            flags |= RVF_FLAG_HAS_RVQS_SEED;
        }

        let _ = validate_wasm_verifier(
            &container.wasm_verifier,
            &manifest_wasm_digest,
            flags,
            &container.wasm_bytes,
            false,
        )?;

        let rvqs_slice: &[u8] = match &container.rvqs_seed_bytes {
            Some(seed_bytes) => {
                let _ = super::rvqs::verify_rvqs(seed_bytes)?;
                if let Some(ref expected_hex) = container.manifest.rvqs_seed_sha256 {
                    let expected = parse_nonzero_sha256_hex(expected_hex, "rvqs_seed_sha256")?;
                    let actual = crate::hash::sha256(seed_bytes);
                    if !ct_eq_32(&actual, &expected) {
                        return Err(RvfError::InvalidF1Manifest {
                            reason: "SHA-256 da semente .rvqs embarcada diverge de rvqs_seed_sha256 no manifesto F1".into(),
                        });
                    }
                }
                seed_bytes.as_slice()
            }
            None => &[],
        };

        let manifest_json =
            serde_json::to_vec(&container.manifest).map_err(|e| RvfError::InvalidSectionJson {
                section: "manifest_f1",
                detail: e.to_string(),
            })?;
        let evidence_json =
            serde_json::to_vec(&container.evidence).map_err(|e| RvfError::InvalidSectionJson {
                section: "evidence",
                detail: e.to_string(),
            })?;
        let wasm_desc_json = serde_json::to_vec(&container.wasm_verifier).map_err(|e| {
            RvfError::InvalidSectionJson {
                section: "wasm_verifier",
                detail: e.to_string(),
            }
        })?;

        let mut body = Vec::new();
        write_section(&mut body, "manifest_f1", &manifest_json)?;
        write_section(&mut body, "evidence", &evidence_json)?;
        write_section(&mut body, "wasm_verifier", &wasm_desc_json)?;
        write_section(&mut body, "wasm_bytes", &container.wasm_bytes)?;
        write_section(&mut body, "rvqs_seed", rvqs_slice)?;

        let body_len = body.len() as u64;
        if body_len > RVF_MAX_BODY_BYTES {
            return Err(RvfError::BodyTooLarge {
                actual: body_len,
                max: RVF_MAX_BODY_BYTES,
            });
        }
        let body_sha256 = crate::hash::sha256(&body);

        let mut out = Vec::with_capacity(RVF_HEADER_LEN + body.len());
        out.extend_from_slice(&RVF_MAGIC);
        out.extend_from_slice(&RVF_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&body_sha256);
        debug_assert_eq!(out.len(), RVF_HEADER_LEN);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Analisa e valida o cabeçalho binário fixo de 48 bytes de um container `.rvf`.
    pub fn parse_rvf_header(bytes: &[u8]) -> Result<RvfHeader, RvfError> {
        if bytes.len() < RVF_HEADER_LEN {
            return Err(RvfError::TruncatedHeader {
                expected: RVF_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().expect("slice de 4 bytes");
        if magic != RVF_MAGIC {
            return Err(RvfError::InvalidMagic { actual: magic });
        }
        let version = u16::from_le_bytes(bytes[4..6].try_into().expect("slice de 2 bytes"));
        if version != RVF_FORMAT_VERSION {
            return Err(RvfError::UnsupportedVersion {
                expected: RVF_FORMAT_VERSION,
                actual: version,
            });
        }
        let flags = u16::from_le_bytes(bytes[6..8].try_into().expect("slice de 2 bytes"));
        let unknown_bits = flags & !RVF_KNOWN_FLAGS_MASK;
        if unknown_bits != 0 {
            return Err(RvfError::UnknownFlags {
                flags,
                unknown_bits,
            });
        }
        let body_len = u64::from_le_bytes(bytes[8..16].try_into().expect("slice de 8 bytes"));
        if body_len > RVF_MAX_BODY_BYTES {
            return Err(RvfError::BodyTooLarge {
                actual: body_len,
                max: RVF_MAX_BODY_BYTES,
            });
        }
        let body_sha256: [u8; 32] = bytes[16..48].try_into().expect("slice de 32 bytes");
        if body_sha256 == [0u8; 32] {
            return Err(RvfError::ZeroBodyDigest);
        }
        Ok(RvfHeader {
            version,
            flags,
            body_len,
            body_sha256,
        })
    }

    /// Valida integralmente um container `.rvf` em modo estritamente *fail-closed*:
    /// cabeçalho, SHA-256 do corpo, enquadramento exato das seções, manifesto F1,
    /// recibos criptográficos AFiR v2 e/ou provas de inclusão `AKG-MMR-v2`,
    /// integridade do verificador offline `.wasm` e validação da semente `.rvqs` embarcada.
    pub fn verify_rvf(
        bytes: &[u8],
        options: &RvfValidationOptions,
    ) -> Result<RvfVerificationReport, RvfError> {
        let header = parse_rvf_header(bytes)?;
        let body = &bytes[RVF_HEADER_LEN..];
        let actual_body_len = body.len() as u64;
        if actual_body_len < header.body_len {
            return Err(RvfError::TruncatedBody {
                expected: header.body_len,
                actual: actual_body_len,
            });
        }
        if actual_body_len > header.body_len {
            return Err(RvfError::TrailingBytes {
                expected: header.body_len,
                actual: actual_body_len,
            });
        }

        let computed_body_sha256 = crate::hash::sha256(body);
        if !ct_eq_32(&computed_body_sha256, &header.body_sha256) {
            return Err(RvfError::BodyDigestMismatch {
                expected: header.body_sha256,
                actual: computed_body_sha256,
            });
        }

        let mut offset = 0usize;
        let manifest_bytes = read_section(body, &mut offset, "manifest_f1")?;
        let evidence_bytes = read_section(body, &mut offset, "evidence")?;
        let wasm_desc_bytes = read_section(body, &mut offset, "wasm_verifier")?;
        let wasm_bytes = read_section(body, &mut offset, "wasm_bytes")?;
        let rvqs_bytes = read_section(body, &mut offset, "rvqs_seed")?;

        if offset != body.len() {
            return Err(RvfError::TrailingBytes {
                expected: offset as u64,
                actual: body.len() as u64,
            });
        }

        let manifest: F1ManifestSection =
            serde_json::from_slice(manifest_bytes).map_err(|e| RvfError::InvalidSectionJson {
                section: "manifest_f1",
                detail: e.to_string(),
            })?;
        let manifest_wasm_digest = validate_f1_manifest(&manifest)?;

        let evidence: EvidenceSection =
            serde_json::from_slice(evidence_bytes).map_err(|e| RvfError::InvalidSectionJson {
                section: "evidence",
                detail: e.to_string(),
            })?;

        if evidence.afir_receipts.is_empty() && evidence.mmr_receipts.is_empty() {
            return Err(RvfError::MissingEvidenceReceipts);
        }
        if options.require_afir && evidence.afir_receipts.is_empty() {
            return Err(RvfError::MissingAfirReceipt);
        }
        if options.require_mmr && evidence.mmr_receipts.is_empty() {
            return Err(RvfError::MissingMmrReceipt);
        }

        let trusted_slices: Vec<&[u8]> = options
            .trusted_afir_public_keys
            .iter()
            .map(Vec::as_slice)
            .collect();
        for (index, receipt) in evidence.afir_receipts.iter().enumerate() {
            crate::afir::verify(receipt, &trusted_slices)
                .map_err(|source| RvfError::InvalidAfirReceipt { index, source })?;
        }

        for (index, entry) in evidence.mmr_receipts.iter().enumerate() {
            let root =
                parse_nonzero_sha256_hex(&entry.root_hex, "mmr_receipt.root_hex").map_err(|e| {
                    RvfError::InvalidMmrReceipt {
                        index,
                        reason: e.to_string(),
                    }
                })?;
            if let Some(ref manifest_mmr_root) = manifest.mmr_root_sha256 {
                let expected_root = parse_nonzero_sha256_hex(manifest_mmr_root, "mmr_root_sha256")?;
                if !ct_eq_32(&root, &expected_root) {
                    return Err(RvfError::InvalidMmrReceipt {
                        index,
                        reason: "raiz MMR do recibo diverge de mmr_root_sha256 no manifesto F1"
                            .into(),
                    });
                }
            }
            let leaf_bytes =
                hex::decode(&entry.leaf_payload_hex).map_err(|_| RvfError::InvalidMmrReceipt {
                    index,
                    reason: "leaf_payload_hex inválido".into(),
                })?;
            if leaf_bytes.is_empty() {
                return Err(RvfError::InvalidMmrReceipt {
                    index,
                    reason: "leaf_payload_hex não pode ser vazio".into(),
                });
            }
            crate::mmr::verify_inclusion_proof_bytes_checked(&leaf_bytes, &entry.proof, &root)
                .map_err(|e| RvfError::InvalidMmrReceipt {
                    index,
                    reason: e.to_string(),
                })?;
        }

        let wasm_descriptor: WasmVerifierDescriptor = serde_json::from_slice(wasm_desc_bytes)
            .map_err(|e| RvfError::InvalidSectionJson {
                section: "wasm_verifier",
                detail: e.to_string(),
            })?;
        let wasm_embedded = validate_wasm_verifier(
            &wasm_descriptor,
            &manifest_wasm_digest,
            header.flags,
            wasm_bytes,
            options.require_embedded_wasm,
        )?;

        let has_rvqs_flag = (header.flags & RVF_FLAG_HAS_RVQS_SEED) != 0;
        let rvqs_header = if has_rvqs_flag {
            if rvqs_bytes.is_empty() {
                return Err(RvfError::MalformedSection {
                    section: "rvqs_seed",
                });
            }
            let verified_seed = super::rvqs::verify_rvqs(rvqs_bytes)?;
            if let Some(ref expected_hex) = manifest.rvqs_seed_sha256 {
                let expected = parse_nonzero_sha256_hex(expected_hex, "rvqs_seed_sha256")?;
                let actual = crate::hash::sha256(rvqs_bytes);
                if !ct_eq_32(&actual, &expected) {
                    return Err(RvfError::InvalidF1Manifest {
                        reason: "SHA-256 da semente .rvqs embarcada diverge de rvqs_seed_sha256 no manifesto F1".into(),
                    });
                }
            }
            Some(verified_seed.header)
        } else {
            if !rvqs_bytes.is_empty() {
                return Err(RvfError::MalformedSection {
                    section: "rvqs_seed",
                });
            }
            None
        };

        Ok(RvfVerificationReport {
            format_version: header.version,
            body_sha256_hex: hex::encode(computed_body_sha256),
            experiment_id: manifest.experiment_id,
            model_id: manifest.model_id,
            afir_receipts_verified: evidence.afir_receipts.len(),
            mmr_receipts_verified: evidence.mmr_receipts.len(),
            wasm_verifier_sha256: wasm_descriptor.wasm_sha256,
            wasm_embedded,
            rvqs_header,
        })
    }
}
