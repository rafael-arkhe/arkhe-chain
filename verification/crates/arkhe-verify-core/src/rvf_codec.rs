//! Contrato canônico e codec nativo `no_std`-friendly para segmentos binários `.rvqs` (64B)
//! e contêineres `.rvf` em `arkhe-verify-core`.
//!
//! Todos os caminhos de parsing e verificação são fail-closed, livres de `unsafe`,
//! livres de dependências `std` e operam sem alocação em heap.

extern crate alloc;

use alloc::vec;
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
    /// Constrói um cabeçalho `.rvqs` selado com `payload_digest` canônico para o `payload` informado.
    pub fn for_payload(
        flags: u16,
        dimension: u32,
        vector_count: u32,
        quantization_codec: RvqsQuantizationCodec,
        metric_kind: RvqsMetricKind,
        segment_id: u64,
        payload: &[u8],
    ) -> Result<Self, RvfCodecError> {
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| RvfCodecError::PayloadLengthMismatch)?;
        let mut header = Self {
            version: RVQS_VERSION_V1,
            flags,
            dimension,
            vector_count,
            quantization_codec,
            metric_kind,
            payload_len,
            segment_id,
            payload_digest: [0u8; 32],
        };
        header.validate()?;
        let prefix = header.encode_prefix_32()?;
        header.payload_digest = compute_rvqs_payload_digest(&prefix, payload);
        Ok(header)
    }

    /// Calcula o comprimento exato esperado do payload em bytes com proteção contra overflow.
    pub fn expected_payload_len(&self) -> Result<u32, RvfCodecError> {
        let bpv = self.quantization_codec.bytes_per_vector(self.dimension);
        self.vector_count
            .checked_mul(bpv)
            .ok_or(RvfCodecError::ArithmeticOverflow)
    }

    /// Valida todos os invariantes estruturais do cabeçalho em modo fail-closed.
    pub fn validate(&self) -> Result<(), RvfCodecError> {
        if self.version != RVQS_VERSION_V1 {
            return Err(RvfCodecError::UnsupportedVersion(self.version));
        }
        if (self.flags & !RVQS_KNOWN_FLAGS_MASK) != 0 {
            return Err(RvfCodecError::UnknownFlags(self.flags));
        }
        if self.dimension == 0 || self.dimension > RVQS_MAX_DIMENSION {
            return Err(RvfCodecError::InvalidDimension(self.dimension));
        }
        if self.vector_count > RVQS_MAX_VECTOR_COUNT {
            return Err(RvfCodecError::InvalidVectorCount(self.vector_count));
        }
        let expected_len = self.expected_payload_len()?;
        if expected_len > RVQS_MAX_PAYLOAD_LEN || self.payload_len != expected_len {
            return Err(RvfCodecError::PayloadLengthMismatch);
        }
        Ok(())
    }

    /// Faz o parsing fail-closed de um cabeçalho `.rvqs` de exatamente 64 bytes (prefixo do slice).
    pub fn parse(bytes: &[u8]) -> Result<Self, RvfCodecError> {
        if bytes.len() < RVQS_HEADER_LEN {
            return Err(RvfCodecError::TruncatedHeader);
        }
        if bytes[0..4] != RVQS_MAGIC {
            return Err(RvfCodecError::InvalidMagic);
        }
        let version = read_u16_le(bytes, 4);
        if version != RVQS_VERSION_V1 {
            return Err(RvfCodecError::UnsupportedVersion(version));
        }
        let flags = read_u16_le(bytes, 6);
        if (flags & !RVQS_KNOWN_FLAGS_MASK) != 0 {
            return Err(RvfCodecError::UnknownFlags(flags));
        }
        let dimension = read_u32_le(bytes, 8);
        let vector_count = read_u32_le(bytes, 12);
        let quantization_codec = RvqsQuantizationCodec::from_u8(bytes[16])?;
        let metric_kind = RvqsMetricKind::from_u8(bytes[17])?;
        if bytes[18] != 0 || bytes[19] != 0 {
            return Err(RvfCodecError::NonZeroReserved);
        }
        let payload_len = read_u32_le(bytes, 20);
        let segment_id = read_u64_le(bytes, 24);
        let mut payload_digest = [0u8; 32];
        payload_digest.copy_from_slice(&bytes[32..64]);

        let header = Self {
            version,
            flags,
            dimension,
            vector_count,
            quantization_codec,
            metric_kind,
            payload_len,
            segment_id,
            payload_digest,
        };
        header.validate()?;
        Ok(header)
    }

    /// Serializa os primeiros 32 bytes canônicos do cabeçalho (usados no cálculo de digest).
    pub fn encode_prefix_32(&self) -> Result<[u8; 32], RvfCodecError> {
        self.validate()?;
        let mut out = [0u8; 32];
        out[0..4].copy_from_slice(&RVQS_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.flags.to_le_bytes());
        out[8..12].copy_from_slice(&self.dimension.to_le_bytes());
        out[12..16].copy_from_slice(&self.vector_count.to_le_bytes());
        out[16] = self.quantization_codec.as_u8();
        out[17] = self.metric_kind.as_u8();
        out[18] = 0;
        out[19] = 0;
        out[20..24].copy_from_slice(&self.payload_len.to_le_bytes());
        out[24..32].copy_from_slice(&self.segment_id.to_le_bytes());
        Ok(out)
    }

    /// Serializa o cabeçalho em um array fixo de 64 bytes (little-endian).
    pub fn encode_to_bytes(&self) -> Result<[u8; RVQS_HEADER_LEN], RvfCodecError> {
        let prefix = self.encode_prefix_32()?;
        let mut out = [0u8; RVQS_HEADER_LEN];
        out[0..32].copy_from_slice(&prefix);
        out[32..64].copy_from_slice(&self.payload_digest);
        Ok(out)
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
        if self.remaining_count == 0 {
            return None;
        }
        self.remaining_count -= 1;
        match parse_and_verify_rvqs_prefix(self.remaining) {
            Ok((segment, consumed)) => {
                self.remaining = &self.remaining[consumed..];
                Some(Ok(segment))
            }
            Err(err) => {
                self.remaining_count = 0;
                self.remaining = &[];
                Some(Err(err))
            }
        }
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
        bytes: &'a [u8],
    ) -> Result<VerifiedRvqsSegment<'a>, RvfCodecError> {
        let (segment, consumed) = parse_and_verify_rvqs_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(RvfCodecError::TrailingBytes);
        }
        Ok(segment)
    }

    fn verify_rvf_container<'a>(
        &self,
        bytes: &'a [u8],
    ) -> Result<VerifiedRvfContainer<'a>, RvfCodecError> {
        if bytes.len() < RVF_HEADER_LEN {
            return Err(RvfCodecError::TruncatedHeader);
        }
        if bytes[0..4] != RVF_MAGIC {
            return Err(RvfCodecError::InvalidMagic);
        }
        let version = read_u16_le(bytes, 4);
        if version != RVF_VERSION_V1 {
            return Err(RvfCodecError::UnsupportedVersion(version));
        }
        let flags = read_u16_le(bytes, 6);
        if (flags & !RVF_KNOWN_FLAGS_MASK) != 0 {
            return Err(RvfCodecError::UnknownFlags(flags));
        }
        let segment_count = read_u32_le(bytes, 8);
        if segment_count == 0 {
            return Err(RvfCodecError::EmptyContainer);
        }
        if segment_count > RVF_MAX_SEGMENTS {
            return Err(RvfCodecError::TooManySegments(segment_count));
        }
        if bytes[12..16] != [0u8; 4] {
            return Err(RvfCodecError::NonZeroReserved);
        }

        let mut container_digest = [0u8; 32];
        container_digest.copy_from_slice(&bytes[16..48]);

        let mut header_prefix_16 = [0u8; 16];
        header_prefix_16.copy_from_slice(&bytes[0..16]);
        let segments_bytes = &bytes[RVF_HEADER_LEN..];

        let expected_digest = compute_rvf_container_digest(&header_prefix_16, segments_bytes);
        if !ct_eq_32(&container_digest, &expected_digest) {
            return Err(RvfCodecError::ContainerDigestMismatch);
        }

        let mut cursor = segments_bytes;
        for _ in 0..segment_count {
            let (_, consumed) = parse_and_verify_rvqs_prefix(cursor)?;
            cursor = &cursor[consumed..];
        }
        if !cursor.is_empty() {
            return Err(RvfCodecError::TrailingBytes);
        }

        Ok(VerifiedRvfContainer {
            version,
            flags,
            segment_count,
            container_digest,
            segments_bytes,
        })
    }
}

/// Calcula o digest SHA-256 separado por domínio de um segmento `.rvqs`.
pub fn compute_rvqs_payload_digest(header_prefix_32: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let mut hasher = CoreSha256::new();
    hasher.update(RVQS_DIGEST_DOMAIN);
    hasher.update(header_prefix_32);
    hasher.update(payload);
    hasher.finalize()
}

/// Calcula o digest SHA-256 separado por domínio de um contêiner `.rvf`.
pub fn compute_rvf_container_digest(
    container_prefix_16: &[u8; 16],
    segments_bytes: &[u8],
) -> [u8; 32] {
    let mut hasher = CoreSha256::new();
    hasher.update(RVF_DIGEST_DOMAIN);
    hasher.update(container_prefix_16);
    hasher.update(segments_bytes);
    hasher.finalize()
}

/// Empacota um segmento `.rvqs` em um buffer de saída pré-alocado, retornando bytes escritos.
///
/// Falha fechado se o cabeçalho for inválido, se `payload.len() != header.payload_len`,
/// se `header.payload_digest` não corresponder ao digest canônico do payload ou se `out` for pequeno.
pub fn pack_rvqs_into(
    header: &RvqsHeader64,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, RvfCodecError> {
    header.validate()?;
    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
    if payload.len() != payload_len {
        return Err(RvfCodecError::PayloadLengthMismatch);
    }
    let total_len = RVQS_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(RvfCodecError::ArithmeticOverflow)?;
    if out.len() < total_len {
        return Err(RvfCodecError::BufferTooSmall);
    }
    let prefix = header.encode_prefix_32()?;
    let expected_digest = compute_rvqs_payload_digest(&prefix, payload);
    if !ct_eq_32(&header.payload_digest, &expected_digest) {
        return Err(RvfCodecError::PayloadDigestMismatch);
    }
    out[0..32].copy_from_slice(&prefix);
    out[32..64].copy_from_slice(&header.payload_digest);
    out[64..total_len].copy_from_slice(payload);
    Ok(total_len)
}

/// Empacota um segmento `.rvqs` alocando um `Vec<u8>`.
pub fn pack_rvqs(header: &RvqsHeader64, payload: &[u8]) -> Result<Vec<u8>, RvfCodecError> {
    header.validate()?;
    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
    if payload.len() != payload_len {
        return Err(RvfCodecError::PayloadLengthMismatch);
    }
    let total_len = RVQS_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(RvfCodecError::ArithmeticOverflow)?;
    let mut buf = vec![0u8; total_len];
    let written = pack_rvqs_into(header, payload, &mut buf)?;
    buf.truncate(written);
    Ok(buf)
}

/// Empacota um contêiner `.rvf` a partir de segmentos `.rvqs` em um buffer pré-alocado.
pub fn pack_rvf_into(
    segments: &[(&RvqsHeader64, &[u8])],
    flags: u16,
    out: &mut [u8],
) -> Result<usize, RvfCodecError> {
    if (flags & !RVF_KNOWN_FLAGS_MASK) != 0 {
        return Err(RvfCodecError::UnknownFlags(flags));
    }
    if segments.is_empty() {
        return Err(RvfCodecError::EmptyContainer);
    }
    let segment_count =
        u32::try_from(segments.len()).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
    if segment_count > RVF_MAX_SEGMENTS {
        return Err(RvfCodecError::TooManySegments(segment_count));
    }

    let total_len = compute_rvf_encoded_len(segments)?;
    if out.len() < total_len {
        return Err(RvfCodecError::BufferTooSmall);
    }

    let mut offset = RVF_HEADER_LEN;
    for (header, payload) in segments {
        let written = pack_rvqs_into(header, payload, &mut out[offset..total_len])?;
        offset = offset
            .checked_add(written)
            .ok_or(RvfCodecError::ArithmeticOverflow)?;
    }

    let mut prefix_16 = [0u8; 16];
    prefix_16[0..4].copy_from_slice(&RVF_MAGIC);
    prefix_16[4..6].copy_from_slice(&RVF_VERSION_V1.to_le_bytes());
    prefix_16[6..8].copy_from_slice(&flags.to_le_bytes());
    prefix_16[8..12].copy_from_slice(&segment_count.to_le_bytes());
    prefix_16[12..16].copy_from_slice(&[0u8; 4]);

    let digest = compute_rvf_container_digest(&prefix_16, &out[RVF_HEADER_LEN..offset]);
    out[0..16].copy_from_slice(&prefix_16);
    out[16..48].copy_from_slice(&digest);
    Ok(offset)
}

/// Empacota um contêiner `.rvf` a partir de segmentos `.rvqs` alocando um `Vec<u8>`.
pub fn pack_rvf(segments: &[(&RvqsHeader64, &[u8])], flags: u16) -> Result<Vec<u8>, RvfCodecError> {
    if (flags & !RVF_KNOWN_FLAGS_MASK) != 0 {
        return Err(RvfCodecError::UnknownFlags(flags));
    }
    if segments.is_empty() {
        return Err(RvfCodecError::EmptyContainer);
    }
    let segment_count =
        u32::try_from(segments.len()).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
    if segment_count > RVF_MAX_SEGMENTS {
        return Err(RvfCodecError::TooManySegments(segment_count));
    }
    let total_len = compute_rvf_encoded_len(segments)?;
    let mut buf = vec![0u8; total_len];
    let written = pack_rvf_into(segments, flags, &mut buf)?;
    buf.truncate(written);
    Ok(buf)
}

fn compute_rvf_encoded_len(segments: &[(&RvqsHeader64, &[u8])]) -> Result<usize, RvfCodecError> {
    let mut total = RVF_HEADER_LEN;
    for (header, payload) in segments {
        header.validate()?;
        let payload_len =
            usize::try_from(header.payload_len).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
        if payload.len() != payload_len {
            return Err(RvfCodecError::PayloadLengthMismatch);
        }
        let seg_len = RVQS_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(RvfCodecError::ArithmeticOverflow)?;
        total = total
            .checked_add(seg_len)
            .ok_or(RvfCodecError::ArithmeticOverflow)?;
    }
    Ok(total)
}

fn parse_and_verify_rvqs_prefix(
    bytes: &[u8],
) -> Result<(VerifiedRvqsSegment<'_>, usize), RvfCodecError> {
    let header = RvqsHeader64::parse(bytes)?;
    let payload_len =
        usize::try_from(header.payload_len).map_err(|_| RvfCodecError::ArithmeticOverflow)?;
    let total_len = RVQS_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(RvfCodecError::ArithmeticOverflow)?;
    if bytes.len() < total_len {
        return Err(RvfCodecError::TruncatedPayload);
    }
    let mut header_prefix_32 = [0u8; 32];
    header_prefix_32.copy_from_slice(&bytes[0..32]);
    let payload = &bytes[RVQS_HEADER_LEN..total_len];
    let expected_digest = compute_rvqs_payload_digest(&header_prefix_32, payload);
    if !ct_eq_32(&header.payload_digest, &expected_digest) {
        return Err(RvfCodecError::PayloadDigestMismatch);
    }
    Ok((VerifiedRvqsSegment { header, payload }, total_len))
}

#[inline]
fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

// ============================================================================
// Implementação mínima FIPS 180-4 SHA-256 em `core` puro (zero deps, no_std)
// ============================================================================

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct CoreSha256 {
    state: [u32; 8],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl CoreSha256 {
    const fn new() -> Self {
        Self {
            state: SHA256_H0,
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let block = self.block;
                self.compress(&block);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut chunk = [0u8; 64];
            chunk.copy_from_slice(&data[..64]);
            self.compress(&chunk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.block[self.block_len] = 0x80;
        self.block_len += 1;
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let block = self.block;
            self.compress(&block);
            self.block.fill(0);
            self.block_len = 0;
        } else {
            self.block[self.block_len..56].fill(0);
        }
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.block;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_sha256_matches_nist_test_vectors() {
        let mut h_empty = CoreSha256::new();
        h_empty.update(b"");
        assert_eq!(
            h_empty.finalize(),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );

        let mut h_abc = CoreSha256::new();
        h_abc.update(b"abc");
        assert_eq!(
            h_abc.finalize(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[cfg(any(
        feature = "full",
        feature = "wasm-verifier",
        feature = "kernel-verifier"
    ))]
    #[test]
    fn core_sha256_matches_crate_hash_sha256() {
        let sample = b"arkhe-rvf-rvqs-parity-check-0123456789abcdefghijklmnopqrstuvwxyz";
        let mut h = CoreSha256::new();
        h.update(&sample[..13]);
        h.update(&sample[13..]);
        assert_eq!(h.finalize(), crate::hash::sha256(sample));
    }

    #[test]
    fn rvqs_and_rvf_roundtrip_zero_alloc_and_vec() {
        let payload_0: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let header_0 = RvqsHeader64::for_payload(
            RVQS_FLAG_L2_NORMALIZED,
            4,
            2,
            RvqsQuantizationCodec::Int8Scalar,
            RvqsMetricKind::Cosine,
            101,
            &payload_0,
        )
        .expect("cabeçalho 0 válido");

        let payload_1: [u8; 6] = [0xaa, 0x55, 0xf0, 0x0f, 0x11, 0x22];
        let header_1 = RvqsHeader64::for_payload(
            0,
            12,
            3,
            RvqsQuantizationCodec::Binary1Bit,
            RvqsMetricKind::L2Squared,
            102,
            &payload_1,
        )
        .expect("cabeçalho 1 válido");

        let mut seg_buf = [0u8; 128];
        let seg_len = pack_rvqs_into(&header_0, &payload_0, &mut seg_buf).expect("pack_rvqs_into");
        assert_eq!(seg_len, RVQS_HEADER_LEN + payload_0.len());

        let verifier = NativeRvfVerifier;
        let verified_seg = verifier
            .verify_rvqs_segment(&seg_buf[..seg_len])
            .expect("verify_rvqs_segment");
        assert_eq!(verified_seg.header, header_0);
        assert_eq!(verified_seg.payload, &payload_0);

        let container_bytes = pack_rvf(
            &[(&header_0, &payload_0), (&header_1, &payload_1)],
            RVF_FLAG_SEALED,
        )
        .expect("pack_rvf");

        let verified_container = verifier
            .verify_rvf_container(&container_bytes)
            .expect("verify_rvf_container");
        assert_eq!(verified_container.version, RVF_VERSION_V1);
        assert_eq!(verified_container.flags, RVF_FLAG_SEALED);
        assert_eq!(verified_container.segment_count, 2);

        let segs: Vec<_> = verified_container
            .segments()
            .collect::<Result<Vec<_>, _>>()
            .expect("iterador de segmentos");
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0].header, header_0);
        assert_eq!(segs[0].payload, &payload_0);
        assert_eq!(segs[1].header, header_1);
        assert_eq!(segs[1].payload, &payload_1);
    }

    #[test]
    fn pack_rejects_small_buffer_and_digest_mismatch() {
        let payload = [1u8, 2, 3, 4];
        let mut header = RvqsHeader64::for_payload(
            0,
            4,
            1,
            RvqsQuantizationCodec::Int8Scalar,
            RvqsMetricKind::DotProduct,
            7,
            &payload,
        )
        .expect("cabeçalho válido");

        let mut tiny = [0u8; 16];
        assert_eq!(
            pack_rvqs_into(&header, &payload, &mut tiny),
            Err(RvfCodecError::BufferTooSmall)
        );

        header.payload_digest[0] ^= 0x01;
        assert_eq!(
            pack_rvqs(&header, &payload),
            Err(RvfCodecError::PayloadDigestMismatch)
        );
    }
}
