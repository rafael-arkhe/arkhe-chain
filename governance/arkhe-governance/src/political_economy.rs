//! Contrato de governança de economia política (`POL-G1`) para métricas de concentração
//! (mercado, compute, dados e poder de barganha) e emissão de cartões assinados
//! deterministicamente com validação fail-closed.
//!
//! Todos os índices de concentração (HHI e participação do maior ator) são representados
//! em pontos-base inteiros (`bps`, onde `10_000 bps = 100,00%`), evitando imprecisão de
//! ponto flutuante (`f64`). As dimensões `region` e `sector` seguem allowlist estrita
//! para evitar explosão de cardinalidade.

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Versão canônica do esquema de `SignedConcentrationCard` (`POL-G1`).
pub const POL_G1_SCHEMA_VERSION: &str = "arkhe.pol_g1.concentration_card.v1";

/// Escala máxima em pontos-base inteiros (`10_000 bps = 100,00%`).
pub const POL_G1_BPS_SCALE: u32 = 10_000;

/// Allowlist estrita de regiões aceitas em snapshots `POL-G1`.
pub const POL_G1_ALLOWED_REGIONS: &[&str] = &["apac", "br", "emea", "eu", "global", "latam", "na"];

/// Allowlist estrita de setores aceitos em snapshots `POL-G1`.
pub const POL_G1_ALLOWED_SECTORS: &[&str] = &[
    "ai_foundation",
    "cloud_compute",
    "data_infrastructure",
    "energy",
    "financial_services",
    "healthcare",
    "public_sector",
    "telecom",
];

/// Dimensões obrigatórias de concentração de poder avaliadas em `POL-G1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerDimension {
    /// Concentração de participação de mercado.
    Market,
    /// Concentração de capacidade computacional (`compute`).
    Compute,
    /// Concentração de acesso ou custódia de dados.
    Data,
    /// Concentração de poder de barganha contratual ou ecossistêmico.
    BargainingPower,
}

impl PowerDimension {
    /// Todas as dimensões obrigatórias em ordem canônica determinística.
    pub const ALL: [Self; 4] = [
        Self::Market,
        Self::Compute,
        Self::Data,
        Self::BargainingPower,
    ];

    /// Retorna o rótulo canônico de baixa cardinalidade para telemetria e serialização.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Market => "market",
            Self::Compute => "compute",
            Self::Data => "data",
            Self::BargainingPower => "bargaining_power",
        }
    }
}

/// Erros fail-closed de validação, cálculo e assinatura de snapshots `POL-G1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PoliticalEconomyError {
    /// Região fora da allowlist canônica [`POL_G1_ALLOWED_REGIONS`].
    UnlistedRegion { region: String },
    /// Setor fora da allowlist canônica [`POL_G1_ALLOWED_SECTORS`].
    UnlistedSector { sector: String },
    /// Dimensão obrigatória ausente no [`ConcentrationSnapshot`].
    MissingDimension { dimension: PowerDimension },
    /// Dimensão informada mais de uma vez no mesmo [`ConcentrationSnapshot`].
    DuplicateDimension { dimension: PowerDimension },
    /// Valor em `bps` fora do intervalo fechado `[0, 10_000]`.
    OutOfRangeBps { field: String, value: u32 },
    /// Soma das participações individuais em `bps` difere de `10_000`.
    InvalidSharesSum { expected: u32, actual: u64 },
    /// Vetor de participações vazio ao calcular HHI.
    EmptyShares,
    /// Contagem de participantes inválida (exige ao menos `1`).
    InvalidParticipantCount {
        dimension: PowerDimension,
        count: u32,
    },
    /// Metadado obrigatório ausente ou em branco (`snapshot_id`, `observed_at_utc`, `key_id`).
    MissingMetadata { field: &'static str },
    /// Assinatura Ed25519 ou digest SHA-256 inválido/adulterado.
    InvalidSignature,
    /// Erro durante serialização JSON canônica.
    SerializationError(String),
}

impl fmt::Display for PoliticalEconomyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnlistedRegion { region } => {
                write!(f, "região fora da allowlist POL-G1: {region}")
            }
            Self::UnlistedSector { sector } => {
                write!(f, "setor fora da allowlist POL-G1: {sector}")
            }
            Self::MissingDimension { dimension } => {
                write!(
                    f,
                    "dimensão obrigatória ausente no snapshot POL-G1: {}",
                    dimension.as_str()
                )
            }
            Self::DuplicateDimension { dimension } => {
                write!(
                    f,
                    "dimensão duplicada no snapshot POL-G1: {}",
                    dimension.as_str()
                )
            }
            Self::OutOfRangeBps { field, value } => {
                write!(
                    f,
                    "valor em bps fora do intervalo [0, {POL_G1_BPS_SCALE}] em {field}: {value}"
                )
            }
            Self::InvalidSharesSum { expected, actual } => {
                write!(
                    f,
                    "soma das participações em bps inválida: esperado {expected}, obtido {actual}"
                )
            }
            Self::EmptyShares => {
                write!(f, "lista de participações em bps não pode ser vazia")
            }
            Self::InvalidParticipantCount { dimension, count } => {
                write!(
                    f,
                    "contagem de participantes inválida em {}: {count}",
                    dimension.as_str()
                )
            }
            Self::MissingMetadata { field } => {
                write!(f, "metadado obrigatório ausente em POL-G1: {field}")
            }
            Self::InvalidSignature => {
                write!(
                    f,
                    "assinatura Ed25519 ou integridade do cartão POL-G1 inválida"
                )
            }
            Self::SerializationError(err) => {
                write!(f, "falha ao serializar cartão POL-G1 canônico: {err}")
            }
        }
    }
}

impl std::error::Error for PoliticalEconomyError {}

/// Medição de concentração para uma única [`PowerDimension`] em inteiros `bps`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DimensionConcentration {
    /// Dimensão de poder avaliada.
    pub dimension: PowerDimension,
    /// Índice Herfindahl-Hirschman (HHI) em pontos-base inteiros (`0..=10_000`).
    pub hhi_bps: u32,
    /// Participação do maior ator em pontos-base inteiros (`0..=10_000`).
    pub top_actor_share_bps: u32,
    /// Quantidade de participantes considerados no cálculo (`>= 1`).
    pub participant_count: u32,
}

impl DimensionConcentration {
    /// Constrói [`DimensionConcentration`] diretamente a partir das participações em `bps`.
    pub fn from_shares(
        _dimension: PowerDimension,
        _shares_bps: &[u32],
    ) -> Result<Self, PoliticalEconomyError> {
        Err(PoliticalEconomyError::SerializationError(
            "implementação pendente (interface fail-first)".to_string(),
        ))
    }

    /// Valida os invariantes fail-closed desta dimensão.
    pub fn validate(&self) -> Result<(), PoliticalEconomyError> {
        Err(PoliticalEconomyError::SerializationError(
            "implementação pendente (interface fail-first)".to_string(),
        ))
    }
}

/// Snapshot consolidado de concentração `POL-G1` exigindo todas as dimensões obrigatórias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcentrationSnapshot {
    /// Identificador estável do snapshot.
    pub snapshot_id: String,
    /// Região canônica pertencente a [`POL_G1_ALLOWED_REGIONS`].
    pub region: String,
    /// Setor canônico pertencente a [`POL_G1_ALLOWED_SECTORS`].
    pub sector: String,
    /// Timestamp UTC ISO-8601 fornecido explicitamente para determinismo.
    pub observed_at_utc: String,
    /// Medições das dimensões de poder (`Market`, `Compute`, `Data`, `BargainingPower`).
    pub dimensions: Vec<DimensionConcentration>,
}

impl ConcentrationSnapshot {
    /// Valida de forma fail-closed allowlists, metadados, limites em `bps` e completude das dimensões.
    pub fn validate(&self) -> Result<(), PoliticalEconomyError> {
        Err(PoliticalEconomyError::SerializationError(
            "implementação pendente (interface fail-first)".to_string(),
        ))
    }

    /// Retorna a medição correspondente à [`PowerDimension`] solicitada, se presente.
    pub fn dimension(&self, dimension: PowerDimension) -> Option<&DimensionConcentration> {
        self.dimensions.iter().find(|d| d.dimension == dimension)
    }

    /// Retorna o maior HHI em `bps` observado entre as dimensões presentes.
    pub fn max_hhi_bps(&self) -> u32 {
        self.dimensions.iter().map(|d| d.hhi_bps).max().unwrap_or(0)
    }
}

/// Cartão de concentração `POL-G1` assinado com Ed25519 e digest SHA-256 determinístico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedConcentrationCard {
    /// Versão do esquema do cartão.
    pub schema_version: String,
    /// Identificador da chave de assinatura no trust store.
    pub key_id: String,
    /// Snapshot validado e com dimensões ordenadas deterministicamente.
    pub snapshot: ConcentrationSnapshot,
    /// Representação JSON canônica (chaves ordenadas lexicograficamente).
    pub canonical_json: String,
    /// Digest SHA-256 em hexadecimal minúsculo calculado sobre `canonical_json`.
    pub sha256_digest: String,
    /// Assinatura Ed25519 em hexadecimal minúsculo sobre o payload com separação de domínio.
    pub signature_hex: String,
    /// Relatório Markdown determinístico em português do Brasil (`pt-BR`).
    pub markdown: String,
}

impl SignedConcentrationCard {
    /// Valida o snapshot de forma fail-closed e emite um [`SignedConcentrationCard`] assinado.
    pub fn issue(
        _snapshot: &ConcentrationSnapshot,
        _key_id: &str,
        _signing_key: &SigningKey,
    ) -> Result<Self, PoliticalEconomyError> {
        Err(PoliticalEconomyError::SerializationError(
            "implementação pendente (interface fail-first)".to_string(),
        ))
    }

    /// Verifica integridade canônica, digest SHA-256, invariantes `POL-G1` e assinatura Ed25519.
    pub fn verify(&self, _verifying_key: &VerifyingKey) -> Result<(), PoliticalEconomyError> {
        Err(PoliticalEconomyError::InvalidSignature)
    }
}

/// Verifica se `region` pertence exatamente à allowlist estrita [`POL_G1_ALLOWED_REGIONS`].
pub fn is_allowed_region(_region: &str) -> bool {
    false
}

/// Verifica se `sector` pertence exatamente à allowlist estrita [`POL_G1_ALLOWED_SECTORS`].
pub fn is_allowed_sector(_sector: &str) -> bool {
    false
}

/// Calcula o índice Herfindahl-Hirschman (HHI) em inteiros `bps` (`0..=10_000`).
pub fn compute_hhi_bps(_shares_bps: &[u32]) -> Result<u32, PoliticalEconomyError> {
    Err(PoliticalEconomyError::SerializationError(
        "implementação pendente (interface fail-first)".to_string(),
    ))
}
