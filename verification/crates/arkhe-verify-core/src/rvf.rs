//! Contrato canônico e codec nativo `no_std`-friendly para segmentos binários `.rvqs` (64B)
//! e contêineres `.rvf` em `arkhe-verify-core`.
//!
//! Todos os caminhos de parsing e verificação são fail-closed, livres de `unsafe`,
//! livres de dependências `std` e operam sem alocação em heap.

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

/// Tamanho fixo do cabeçalho binário `.rvqs` em bytes.
pub const RVQS_HEADER_LEN: usize = 64;

/// Assinatura mágica canônica do cabeçalho `.rvqs`.
pub const RVQS_MAGIC: [u8; 4] = *b"RVQS";

/// Versão canônica v1 do formato `.rvqs`.
pub const RVQS_VERSION_V1: u16 = 1;

/// Flag indicando vetores normalizados em norma L2 antes da quantização.
pub const RVQS_FLAG_L2_NORMALIZED: u16 = 0x0001;

/// Máscara de bits conhecidos de flags `.rvqs` (qualquer bit fora desta máscara falha fechado).
pub const RVQS_KNOWN_FLAGS_MASK: u16 = RVQS_FLAG_L2_NORMALIZED;

/// Limite superior fail-closed de dimensão vetorial em `.rvqs`.
pub const RVQS_MAX_DIMENSION: u32 = 65_536;

/// Limite superior fail-closed de contagem de vetores por segmento `.rvqs`.
pub const RVQS_MAX_VECTOR_COUNT: u32 = 16_777_216;

/// Limite superior fail-closed de tamanho de payload por segmento `.rvqs` (64 MiB).
pub const RVQS_MAX_PAYLOAD_LEN: u32 = 64 * 1024 * 1024;

/// Domínio de separação SHA-256 para integridade de segmento `.rvqs`.
pub const RVQS_DIGEST_DOMAIN: &[u8] = b"ARKHE:RVQS:SEGMENT:v1\0";

/// Tamanho fixo do cabeçalho binário `.rvf` em bytes.
pub const RVF_HEADER_LEN: usize = 48;

/// Assinatura mágica canônica do contêiner `.rvf`.
pub const RVF_MAGIC: [u8; 4] = *b"RVF1";

/// Versão canônica v1 do formato `.rvf`.
pub const RVF_VERSION_V1: u16 = 1;

/// Flag indicando contêiner `.rvf` selado de forma determinística.
pub const RVF_FLAG_SEALED: u16 = 0x0001;

/// Máscara de bits conhecidos de flags `.rvf` (qualquer bit fora desta máscara falha fechado).
pub const RVF_KNOWN_FLAGS_MASK: u16 = RVF_FLAG_SEALED;

/// Limite superior fail-closed de segmentos `.rvqs` em um contêiner `.rvf`.
pub const RVF_MAX_SEGMENTS: u32 = 1_024;

/// Domínio de separação SHA-256 para integridade do contêiner `.rvf`.
pub const RVF_DIGEST_DOMAIN: &[u8] = b"ARKHE:RVF:CONTAINER:v1\0";

/// Codec de quantização suportado em segmentos `.rvqs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RvqsQuantizationCodec {
    /// Quantização escalar simétrica em 8 bits por coordenada (1 byte por dimensão).
    Int8Scalar = 1,
    /// Quantização binária em 1 bit por coordenada (`ceil(dimension / 8)` bytes por vetor).
    Binary1Bit = 2,
    /// Quantização por produto em 4 bits por coordenada (`ceil(dimension / 2)` bytes por vetor).
    ProductQuant4Bit = 3,
}

impl RvqsQuantizationCodec {
    /// Converte o discriminante binário de 1 byte para o codec canônico, falhando fechado se desconhecido.
    #[inline]
    pub const fn from_u8(raw: u8) -> Result<Self, RvfCodecError> {
        match raw {
            1 => Ok(Self::Int8Scalar),
            2 => Ok(Self::Binary1Bit),
            3 => Ok(Self::ProductQuant4Bit),
            _ => Err(RvfCodecError::UnknownQuantizationCodec(raw)),
        }
    }

    /// Retorna o discriminante binário canônico de 1 byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Calcula o número exato de bytes por vetor para a dimensão informada.
    #[inline]
    pub const fn bytes_per_vector(self, dimension: u32) -> u32 {
        match self {
            Self::Int8Scalar => dimension,
            Self::Binary1Bit => dimension.div_ceil(8),
            Self::ProductQuant4Bit => dimension.div_ceil(2),
        }
    }
}

/// Métrica de distância canônica associada a um segmento `.rvqs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RvqsMetricKind {
    /// Similaridade / distância de cosseno.
    Cosine = 1,
    /// Distância euclidiana ao quadrado (L2²).
    L2Squared = 2,
    /// Produto interno (dot product).
    DotProduct = 3,
}

impl RvqsMetricKind {
    /// Converte o discriminante binário de 1 byte para a métrica canônica, falhando fechado se desconhecida.
    #[inline]
    pub const fn from_u8(raw: u8) -> Result<Self, RvfCodecError> {
        match raw {
            1 => Ok(Self::Cosine),
            2 => Ok(Self::L2Squared),
            3 => Ok(Self::DotProduct),
            _ => Err(RvfCodecError::UnknownMetricKind(raw)),
        }
    }

    /// Retorna o discriminante binário canônico de 1 byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Erros determinísticos fail-closed do codec `.rvqs` / `.rvf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RvfCodecError {
    /// Implementação ainda não concluída (stub de contrato).
    NotImplemented,
    /// Cabeçalho menor que o tamanho fixo exigido.
    TruncatedHeader,
    /// Payload menor que o comprimento declarado no cabeçalho.
    TruncatedPayload,
    /// Bytes excedentes após o término canônico do segmento ou contêiner.
    TrailingBytes,
    /// Assinatura mágica inválida.
    InvalidMagic,
    /// Versão de formato não suportada.
    UnsupportedVersion(u16),
    /// Bits desconhecidos ou reservados definidos em `flags`.
    UnknownFlags(u16),
    /// Bytes reservados diferentes de zero.
    NonZeroReserved,
    /// Dimensão vetorial inválida (zero ou acima do limite).
    InvalidDimension(u32),
    /// Contagem de vetores acima do limite permitido.
    InvalidVectorCount(u32),
    /// Codec de quantização desconhecido.
    UnknownQuantizationCodec(u8),
    /// Métrica de distância desconhecida.
    UnknownMetricKind(u8),
    /// Estouro aritmético ao calcular tamanhos ou offsets.
    ArithmeticOverflow,
    /// Comprimento de payload incompatível com `(dimension, vector_count, quantization_codec)` ou limite máximo.
    PayloadLengthMismatch,
    /// Digest SHA-256 do segmento `.rvqs` divergente.
    PayloadDigestMismatch,
    /// Contêiner `.rvf` sem segmentos (`segment_count == 0`).
    EmptyContainer,
    /// Contêiner `.rvf` excede o número máximo de segmentos permitido.
    TooManySegments(u32),
    /// Digest SHA-256 do contêiner `.rvf` divergente.
    ContainerDigestMismatch,
    /// Buffer de saída insuficiente para serialização sem alocação.
    BufferTooSmall,
}

impl RvfCodecError {
    /// Código estável em `snake_case` para interoperabilidade com vetores dourados Rust/Python.
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotImplemented => "not_implemented",
            Self::TruncatedHeader => "truncated_header",
            Self::TruncatedPayload => "truncated_payload",
            Self::TrailingBytes => "trailing_bytes",
            Self::InvalidMagic => "invalid_magic",
            Self::UnsupportedVersion(_) => "unsupported_version",
            Self::UnknownFlags(_) => "unknown_flags",
            Self::NonZeroReserved => "non_zero_reserved",
            Self::InvalidDimension(_) => "invalid_dimension",
            Self::InvalidVectorCount(_) => "invalid_vector_count",
            Self::UnknownQuantizationCodec(_) => "unknown_quantization_codec",
            Self::UnknownMetricKind(_) => "unknown_metric_kind",
            Self::ArithmeticOverflow => "arithmetic_overflow",
            Self::PayloadLengthMismatch => "payload_length_mismatch",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::EmptyContainer => "empty_container",
            Self::TooManySegments(_) => "too_many_segments",
            Self::ContainerDigestMismatch => "container_digest_mismatch",
            Self::BufferTooSmall => "buffer_too_small",
        }
    }
}

impl fmt::Display for RvfCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FAIL_CLOSED: rvf_codec_error({})", self.code())
    }
}

/// Cabeçalho binário fixo de 64 bytes de um segmento `.rvqs` (little-endian).
///
/// Layout canônico (64 bytes):
/// - `0..4`: `magic` (`b"RVQS"`)
/// - `4..6`: `version` (`u16` LE, `1`)
/// - `6..8`: `flags` (`u16` LE, máscara [`RVQS_KNOWN_FLAGS_MASK`])
/// - `8..12`: `dimension` (`u32` LE, `1..=RVQS_MAX_DIMENSION`)
/// - `12..16`: `vector_count` (`u32` LE, `0..=RVQS_MAX_VECTOR_COUNT`)
/// - `16`: `quantization_codec` (`u8`)
/// - `17`: `metric_kind` (`u8`)
/// - `18..20`: `reserved` (`[u8; 2]`, obrigatório `[0, 0]`)
/// - `20..24`: `payload_len` (`u32` LE)
/// - `24..32`: `segment_id` (`u64` LE)
/// - `32..64`: `payload_digest` (`[u8; 32]`, `SHA-256(RVQS_DIGEST_DOMAIN || header[0..32] || payload)`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RvqsHeader64 {
    pub version: u16,
    pub flags: u16,
    pub dimension: u32,
    pub vector_count: u32,
    pub quantization_codec: RvqsQuantizationCodec,
    pub metric_kind: RvqsMetricKind,
    pub payload_len: u32,
    pub segment_id: u64,
    pub payload_digest: [u8; 32],
}

impl RvqsHeader64 {
    /// Faz o parsing fail-closed de um cabeçalho `.rvqs` de exatamente 64 bytes (prefixo do slice).
    pub fn parse(_bytes: &[u8]) -> Result<Self, RvfCodecError> {
        Err(RvfCodecError::NotImplemented)
    }

    /// Valida todos os invariantes estruturais do cabeçalho em modo fail-closed.
    pub fn validate(&self) -> Result<(), RvfCodecError> {
        Err(RvfCodecError::NotImplemented)
    }

    /// Serializa o cabeçalho em um array fixo de 64 bytes (little-endian).
    pub fn encode_to_bytes(&self) -> Result<[u8; RVQS_HEADER_LEN], RvfCodecError> {
        Err(RvfCodecError::NotImplemented)
    }
}

/// Segmento `.rvqs` já verificado (cabeçalho de 64B + fatia imutável do payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRvqsSegment<'a> {
    pub header: RvqsHeader64,
    pub payload: &'a [u8],
}

/// Contêiner `.rvf` já verificado em memória sem alocação.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedRvfContainer<'a> {
    pub version: u16,
    pub flags: u16,
    pub segment_count: u32,
    pub container_digest: [u8; 32],
    pub(crate) segments_bytes: &'a [u8],
}

impl<'a> VerifiedRvfContainer<'a> {
    /// Retorna um iterador zero-alloc sobre os segmentos `.rvqs` verificados do contêiner.
    pub fn segments(&self) -> RvqsSegmentIter<'a> {
        RvqsSegmentIter {
            remaining: self.segments_bytes,
            remaining_count: self.segment_count,
        }
    }
}

/// Iterador zero-alloc sobre segmentos `.rvqs` dentro de um [`VerifiedRvfContainer`].
#[derive(Debug, Clone)]
pub struct RvqsSegmentIter<'a> {
    remaining: &'a [u8],
    remaining_count: u32,
}

impl<'a> Iterator for RvqsSegmentIter<'a> {
    type Item = Result<VerifiedRvqsSegment<'a>, RvfCodecError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_count == 0 || self.remaining.is_empty() {
            return None;
        }
        self.remaining_count -= 1;
        Some(Err(RvfCodecError::NotImplemented))
    }
}

/// Contrato de verificação fail-closed para cabeçalhos/segmentos `.rvqs` e contêineres `.rvf`.
pub trait RvfVerifier {
    /// Faz o parsing e validação fail-closed do cabeçalho `.rvqs` (64 bytes).
    fn verify_rvqs_header(&self, bytes: &[u8]) -> Result<RvqsHeader64, RvfCodecError>;

    /// Verifica integralmente um segmento `.rvqs` (cabeçalho 64B + payload + digest SHA-256).
    fn verify_rvqs_segment<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<VerifiedRvqsSegment<'a>, RvfCodecError>;

    /// Verifica integralmente um contêiner `.rvf` (cabeçalho 48B + digest + todos os segmentos `.rvqs`).
    fn verify_rvf_container<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<VerifiedRvfContainer<'a>, RvfCodecError>;
}

/// Implementação nativa `no_std`-friendly de [`RvfVerifier`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NativeRvfVerifier;

impl RvfVerifier for NativeRvfVerifier {
    fn verify_rvqs_header(&self, bytes: &[u8]) -> Result<RvqsHeader64, RvfCodecError> {
        RvqsHeader64::parse(bytes)
    }

    fn verify_rvqs_segment<'a>(
        &self,
        _bytes: &'a [u8],
    ) -> Result<VerifiedRvqsSegment<'a>, RvfCodecError> {
        Err(RvfCodecError::NotImplemented)
    }

    fn verify_rvf_container<'a>(
        &self,
        _bytes: &'a [u8],
    ) -> Result<VerifiedRvfContainer<'a>, RvfCodecError> {
        Err(RvfCodecError::NotImplemented)
    }
}

/// Empacota um segmento `.rvqs` em um buffer de saída pré-alocado, retornando bytes escritos.
pub fn pack_rvqs_into(
    _header: &RvqsHeader64,
    _payload: &[u8],
    _out: &mut [u8],
) -> Result<usize, RvfCodecError> {
    Err(RvfCodecError::NotImplemented)
}

/// Empacota um segmento `.rvqs` alocando um `Vec<u8>`.
pub fn pack_rvqs(_header: &RvqsHeader64, _payload: &[u8]) -> Result<Vec<u8>, RvfCodecError> {
    Err(RvfCodecError::NotImplemented)
}

/// Empacota um contêiner `.rvf` a partir de segmentos `.rvqs` em um buffer pré-alocado.
pub fn pack_rvf_into(
    _segments: &[(&RvqsHeader64, &[u8])],
    _flags: u16,
    _out: &mut [u8],
) -> Result<usize, RvfCodecError> {
    Err(RvfCodecError::NotImplemented)
}

/// Empacota um contêiner `.rvf` a partir de segmentos `.rvqs` alocando um `Vec<u8>`.
pub fn pack_rvf(
    _segments: &[(&RvqsHeader64, &[u8])],
    _flags: u16,
) -> Result<Vec<u8>, RvfCodecError> {
    Err(RvfCodecError::NotImplemented)
}
