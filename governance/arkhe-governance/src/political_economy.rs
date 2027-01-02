//! Contrato de governança de economia política (`POL-G1`) para métricas de concentração
//! (mercado, compute, dados e poder de barganha) e emissão de cartões assinados
//! deterministicamente com validação fail-closed.
//!
//! Todos os índices de concentração (HHI e participação do maior ator) são representados
//! em pontos-base inteiros (`bps`, onde `10_000 bps = 100,00%`), evitando imprecisão de
//! ponto flutuante (`f64`). As dimensões `region` e `sector` seguem allowlist estrita
//! para evitar explosão de cardinalidade.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt;

/// Versão canônica do esquema de `SignedConcentrationCard` (`POL-G1`).
pub const POL_G1_SCHEMA_VERSION: &str = "arkhe.pol_g1.concentration_card.v1";

/// Prefixo de separação de domínio aplicado antes da assinatura Ed25519.
const POL_G1_SIGNATURE_DOMAIN: &[u8] = b"arkhe.pol_g1.concentration_card.v1:";

/// Escala máxima em pontos-base inteiros (`10_000 bps = 100,00%`).
pub const POL_G1_BPS_SCALE: u32 = 10_000;

/// Códigos não segmentados explicitamente proibidos em snapshots `POL-G1`.
pub const POL_G1_FORBIDDEN_UNSEGMENTED_CODES: &[&str] = &[
    "",
    "001",
    "ALL",
    "ANY",
    "GLOBAL",
    "WORLD",
    "UNSEGMENTED",
    "UNKNOWN",
    "GENERAL",
    "N/A",
    "NA",
    "NONE",
    "TBD",
    "TODO",
    "PLACEHOLDER",
];

/// Allowlist estrita de regiões segmentadas (ISO-3166 alpha-2/subdivisão e UN M49,
/// proibindo `"global"`, `"na"` e `"001"`) alinhada a `scripts/release_governance_contract.py`.
pub const POL_G1_ALLOWED_REGIONS: &[&str] = &[
    "142", "150", "419", "AU", "BR", "BR-SP", "CA", "DE", "EU", "FR", "GB", "IN", "JP", "MX", "SG",
    "US",
];

/// Allowlist estrita de setores padronizados (`CNAE-*`/`ISIC-*`, proibindo slugs livres)
/// alinhada a `scripts/release_governance_contract.py`.
pub const POL_G1_ALLOWED_SECTORS: &[&str] = &[
    "CNAE-3511",
    "CNAE-6110",
    "CNAE-6201",
    "CNAE-6311",
    "CNAE-6421",
    "CNAE-8411",
    "CNAE-8610",
    "ISIC-D35",
    "ISIC-J61",
    "ISIC-J62",
    "ISIC-J63",
    "ISIC-K64",
    "ISIC-O84",
    "ISIC-Q86",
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
    /// Valor em `bps` fora do intervalo fechado `[1, 10_000]`.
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
                    "valor em bps fora do intervalo [1, {POL_G1_BPS_SCALE}] em {field}: {value}"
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
    /// Índice Herfindahl-Hirschman (HHI) em pontos-base inteiros (`1..=10_000`).
    pub hhi_bps: u32,
    /// Participação do maior ator em pontos-base inteiros (`1..=10_000`).
    pub top_actor_share_bps: u32,
    /// Quantidade de participantes considerados no cálculo (`>= 1`).
    pub participant_count: u32,
}

impl DimensionConcentration {
    /// Constrói [`DimensionConcentration`] diretamente a partir das participações em `bps`.
    pub fn from_shares(
        dimension: PowerDimension,
        shares_bps: &[u32],
    ) -> Result<Self, PoliticalEconomyError> {
        let hhi_bps = compute_hhi_bps(shares_bps)?;
        let top_actor_share_bps = shares_bps.iter().copied().max().unwrap_or(0);
        let participant_count = u32::try_from(shares_bps.len()).unwrap_or(u32::MAX);
        let entry = Self {
            dimension,
            hhi_bps,
            top_actor_share_bps,
            participant_count,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Valida os invariantes fail-closed desta dimensão.
    pub fn validate(&self) -> Result<(), PoliticalEconomyError> {
        if self.participant_count == 0 {
            return Err(PoliticalEconomyError::InvalidParticipantCount {
                dimension: self.dimension,
                count: self.participant_count,
            });
        }
        if self.hhi_bps == 0 || self.hhi_bps > POL_G1_BPS_SCALE {
            return Err(PoliticalEconomyError::OutOfRangeBps {
                field: format!("{}.hhi_bps", self.dimension.as_str()),
                value: self.hhi_bps,
            });
        }
        if self.top_actor_share_bps == 0 || self.top_actor_share_bps > POL_G1_BPS_SCALE {
            return Err(PoliticalEconomyError::OutOfRangeBps {
                field: format!("{}.top_actor_share_bps", self.dimension.as_str()),
                value: self.top_actor_share_bps,
            });
        }
        Ok(())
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
        if self.snapshot_id.trim().is_empty() {
            return Err(PoliticalEconomyError::MissingMetadata {
                field: "snapshot_id",
            });
        }
        if self.observed_at_utc.trim().is_empty() {
            return Err(PoliticalEconomyError::MissingMetadata {
                field: "observed_at_utc",
            });
        }
        if !is_allowed_region(&self.region) {
            return Err(PoliticalEconomyError::UnlistedRegion {
                region: self.region.clone(),
            });
        }
        if !is_allowed_sector(&self.sector) {
            return Err(PoliticalEconomyError::UnlistedSector {
                sector: self.sector.clone(),
            });
        }

        let mut seen = BTreeSet::new();
        for dim in &self.dimensions {
            if !seen.insert(dim.dimension) {
                return Err(PoliticalEconomyError::DuplicateDimension {
                    dimension: dim.dimension,
                });
            }
            dim.validate()?;
        }

        for required in PowerDimension::ALL {
            if !seen.contains(&required) {
                return Err(PoliticalEconomyError::MissingDimension {
                    dimension: required,
                });
            }
        }

        Ok(())
    }

    /// Retorna a medição correspondente à [`PowerDimension`] solicitada, se presente.
    pub fn dimension(&self, dimension: PowerDimension) -> Option<&DimensionConcentration> {
        self.dimensions.iter().find(|d| d.dimension == dimension)
    }

    /// Retorna o maior HHI em `bps` observado entre as dimensões presentes.
    pub fn max_hhi_bps(&self) -> u32 {
        self.dimensions.iter().map(|d| d.hhi_bps).max().unwrap_or(0)
    }

    fn canonicalized(&self) -> Self {
        let mut dimensions = self.dimensions.clone();
        dimensions.sort_by_key(|d| d.dimension);
        Self {
            snapshot_id: self.snapshot_id.trim().to_string(),
            region: self.region.clone(),
            sector: self.sector.clone(),
            observed_at_utc: self.observed_at_utc.trim().to_string(),
            dimensions,
        }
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
        snapshot: &ConcentrationSnapshot,
        key_id: &str,
        signing_key: &SigningKey,
    ) -> Result<Self, PoliticalEconomyError> {
        snapshot.validate()?;
        let normalized_key_id = key_id.trim();
        if normalized_key_id.is_empty() {
            return Err(PoliticalEconomyError::MissingMetadata { field: "key_id" });
        }

        let canonical_snapshot = snapshot.canonicalized();
        let schema_version = POL_G1_SCHEMA_VERSION.to_string();
        let canonical_json =
            build_canonical_json(&schema_version, normalized_key_id, &canonical_snapshot)?;
        let sha256_digest = hex::encode(arkhe_verify_core::hash::sha256(canonical_json.as_bytes()));
        let signing_msg = domain_separated_message(canonical_json.as_bytes());
        let signature = signing_key.sign(&signing_msg);
        let signature_hex = hex::encode(signature.to_bytes());
        let markdown = render_markdown(
            &schema_version,
            normalized_key_id,
            &canonical_snapshot,
            &sha256_digest,
            &signature_hex,
        );

        Ok(Self {
            schema_version,
            key_id: normalized_key_id.to_string(),
            snapshot: canonical_snapshot,
            canonical_json,
            sha256_digest,
            signature_hex,
            markdown,
        })
    }

    /// Verifica integridade canônica, digest SHA-256, invariantes `POL-G1` e assinatura Ed25519.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), PoliticalEconomyError> {
        if self.schema_version != POL_G1_SCHEMA_VERSION {
            return Err(PoliticalEconomyError::InvalidSignature);
        }
        self.snapshot.validate()?;

        let expected_canonical = build_canonical_json(
            &self.schema_version,
            self.key_id.trim(),
            &self.snapshot.canonicalized(),
        )?;
        if expected_canonical != self.canonical_json {
            return Err(PoliticalEconomyError::InvalidSignature);
        }

        let expected_digest = hex::encode(arkhe_verify_core::hash::sha256(
            self.canonical_json.as_bytes(),
        ));
        if expected_digest != self.sha256_digest {
            return Err(PoliticalEconomyError::InvalidSignature);
        }

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|_| PoliticalEconomyError::InvalidSignature)?;
        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| PoliticalEconomyError::InvalidSignature)?;
        let signature = Signature::from_bytes(&sig_array);
        let signing_msg = domain_separated_message(self.canonical_json.as_bytes());
        verifying_key
            .verify_strict(&signing_msg, &signature)
            .map_err(|_| PoliticalEconomyError::InvalidSignature)?;

        Ok(())
    }
}

/// Verifica se `region` pertence exatamente à allowlist estrita [`POL_G1_ALLOWED_REGIONS`]
/// e não corresponde a código não segmentado proibido (`"global"`, `"na"`, `"001"`, etc.).
pub fn is_allowed_region(region: &str) -> bool {
    let upper = region.trim().to_ascii_uppercase();
    if POL_G1_FORBIDDEN_UNSEGMENTED_CODES.contains(&upper.as_str()) {
        return false;
    }
    POL_G1_ALLOWED_REGIONS.contains(&region)
}

/// Verifica se `sector` pertence exatamente à allowlist estrita [`POL_G1_ALLOWED_SECTORS`]
/// e não corresponde a código não segmentado proibido.
pub fn is_allowed_sector(sector: &str) -> bool {
    let upper = sector.trim().to_ascii_uppercase();
    if POL_G1_FORBIDDEN_UNSEGMENTED_CODES.contains(&upper.as_str()) {
        return false;
    }
    POL_G1_ALLOWED_SECTORS.contains(&sector)
}

/// Calcula o índice Herfindahl-Hirschman (HHI) em inteiros `bps` (`1..=10_000`).
///
/// Fórmula exata em aritmética inteira com arredondamento half-up:
/// `HHI_bps = round(sum(s_i^2) / 10_000)` para `s_i` em `[1, 10_000]` com `sum(s_i) == 10_000`.
pub fn compute_hhi_bps(shares_bps: &[u32]) -> Result<u32, PoliticalEconomyError> {
    if shares_bps.is_empty() {
        return Err(PoliticalEconomyError::EmptyShares);
    }

    let mut total: u64 = 0;
    let mut sum_sq: u128 = 0;
    for &share in shares_bps {
        if share == 0 || share > POL_G1_BPS_SCALE {
            return Err(PoliticalEconomyError::OutOfRangeBps {
                field: "shares_bps".to_string(),
                value: share,
            });
        }
        total += u64::from(share);
        let s = u128::from(share);
        sum_sq += s * s;
    }

    if total != u64::from(POL_G1_BPS_SCALE) {
        return Err(PoliticalEconomyError::InvalidSharesSum {
            expected: POL_G1_BPS_SCALE,
            actual: total,
        });
    }

    let scale = u128::from(POL_G1_BPS_SCALE);
    let rounded = (sum_sq + (scale / 2)) / scale;
    let hhi_bps = u32::try_from(rounded)
        .unwrap_or(POL_G1_BPS_SCALE)
        .min(POL_G1_BPS_SCALE);
    Ok(hhi_bps)
}

fn domain_separated_message(canonical_json: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(POL_G1_SIGNATURE_DOMAIN.len() + canonical_json.len());
    msg.extend_from_slice(POL_G1_SIGNATURE_DOMAIN);
    msg.extend_from_slice(canonical_json);
    msg
}

fn build_canonical_json(
    schema_version: &str,
    key_id: &str,
    snapshot: &ConcentrationSnapshot,
) -> Result<String, PoliticalEconomyError> {
    let payload = serde_json::json!({
        "dimensions": snapshot.dimensions,
        "key_id": key_id,
        "observed_at_utc": snapshot.observed_at_utc,
        "region": snapshot.region,
        "schema_version": schema_version,
        "sector": snapshot.sector,
        "snapshot_id": snapshot.snapshot_id,
    });
    let mut out = String::new();
    write_canonical_json(&payload, &mut out)?;
    Ok(out)
}

fn write_canonical_json(value: &Value, out: &mut String) -> Result<(), PoliticalEconomyError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            let encoded = serde_json::to_string(value)
                .map_err(|err| PoliticalEconomyError::SerializationError(err.to_string()))?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(k, _)| *k);
            out.push('{');
            for (idx, (key, val)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(key)
                    .map_err(|err| PoliticalEconomyError::SerializationError(err.to_string()))?;
                out.push_str(&encoded_key);
                out.push(':');
                write_canonical_json(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn render_markdown(
    schema_version: &str,
    key_id: &str,
    snapshot: &ConcentrationSnapshot,
    sha256_digest: &str,
    signature_hex: &str,
) -> String {
    let mut md = String::new();
    md.push_str("# Cartão Assinado de Concentração (POL-G1)\n\n");
    md.push_str(&format!("- **Esquema:** `{schema_version}`\n"));
    md.push_str(&format!("- **Snapshot ID:** `{}`\n", snapshot.snapshot_id));
    md.push_str(&format!("- **Região:** `{}`\n", snapshot.region));
    md.push_str(&format!("- **Setor:** `{}`\n", snapshot.sector));
    md.push_str(&format!(
        "- **Observado em (UTC):** `{}`\n",
        snapshot.observed_at_utc
    ));
    md.push_str(&format!("- **Chave de assinatura:** `{key_id}`\n"));
    md.push_str(&format!("- **Digest SHA-256:** `{sha256_digest}`\n"));
    md.push_str(&format!("- **Assinatura Ed25519:** `{signature_hex}`\n\n"));

    md.push_str("## Dimensões de Poder\n\n");
    md.push_str("| Dimensão | HHI (bps) | Maior Ator (bps) | Participantes |\n");
    md.push_str("| --- | ---: | ---: | ---: |\n");
    for dim in &snapshot.dimensions {
        md.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            dim.dimension.as_str(),
            dim.hhi_bps,
            dim.top_actor_share_bps,
            dim.participant_count
        ));
    }
    md
}

// ============================================================================
// Isolamento Econômico Fail-Closed (`FC-07` / `ADV-SA-09`: `ECON -.-> V4`)
// ============================================================================

/// Tag obrigatória para qualquer payload econômico, de faturamento (`billing`),
/// stake/pagamento ou job DePIN (`FC-07` / `SA-I09`).
pub const ECON_ISOLATION_TAG: &str = "RESOURCE_PROVISIONING_ONLY";

/// Invariante estrita de peso de voto para payloads econômicos/billing/DePIN:
/// economia provê recursos, nunca peso de voto em governança ou registro.
pub const ECON_ISOLATION_REQUIRED_VOTE_WEIGHT: u64 = 0;

/// Código de erro canônico retornado em modo fail-closed diante de qualquer
/// violação de isolamento econômico (`ECON -.-> V4`).
pub const ECON_ISOLATION_VIOLATION_CODE: &str = crate::P2_CODE_ECON_ISOLATION_VIOLATION;

/// Identificador canônico do loop de billing/economia cuja origem nunca pode
/// atribuir peso de voto em governança (`L7`, `L10 Quórum`) ou `ModelRegistry`.
pub const ECON_BILLING_ORIGIN_LOOP: &str = "vuRjRlhmN9M";

/// Origem declarada de um payload econômico/billing/DePIN sujeito ao isolamento `FC-07`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EconomicPayloadOrigin {
    /// Loop econômico/billing canônico `vuRjRlhmN9M`.
    BillingLoopVuRjRlhmN9M,
    /// Faturamento, plano ou assinatura comercial.
    Billing,
    /// Stake, pagamento ou liquidação financeira.
    StakePayment,
    /// Job ou recibo de provisão computacional DePIN.
    DepinJob,
    /// Outra origem econômica declarada explicitamente.
    Custom(String),
}

impl EconomicPayloadOrigin {
    /// Retorna o rótulo canônico da origem econômica.
    pub fn as_str(&self) -> &str {
        match self {
            Self::BillingLoopVuRjRlhmN9M => ECON_BILLING_ORIGIN_LOOP,
            Self::Billing => "billing",
            Self::StakePayment => "stake_payment",
            Self::DepinJob => "depin_job",
            Self::Custom(label) => label.as_str(),
        }
    }
}

/// Superfície de governança ou registro protegida contra vazamento de peso econômico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceTargetSurface {
    /// Guardiões L7 / Warden Triumvirate.
    L7GuardianTriumvirate,
    /// Quórum federado L10.
    L10FederationQuorum,
    /// Promoção ou fixação no `ModelRegistry`.
    ModelRegistryPromotion,
    /// Ativação de política constitucional ou de mandato.
    PolicyActivation,
}

impl GovernanceTargetSurface {
    /// Retorna o identificador canônico da superfície protegida.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::L7GuardianTriumvirate => "L7_GUARDIAN_TRIUMVIRATE",
            Self::L10FederationQuorum => "L10_QUORUM",
            Self::ModelRegistryPromotion => "MODEL_REGISTRY",
            Self::PolicyActivation => "POLICY_ACTIVATION",
        }
    }
}

/// Payload econômico/billing/DePIN submetido para validação de isolamento `FC-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicProvisioningPayload {
    /// Origem econômica do payload (`vuRjRlhmN9M`, billing, stake/pagamento, DePIN).
    pub origin: EconomicPayloadOrigin,
    /// Referência auditável do evento econômico (fatura, job DePIN, recibo).
    pub source_ref: String,
    /// Tag obrigatória: deve ser exatamente `Some("RESOURCE_PROVISIONING_ONLY")`.
    pub isolation_tag: Option<String>,
    /// Peso de voto declarado: deve ser estritamente `0` (`vote_weight == 0`).
    pub vote_weight: u64,
    /// Superfície de governança/registro eventualmente alvejada pelo payload.
    pub target_surface: Option<GovernanceTargetSurface>,
    /// Indica se o payload tenta influenciar decisão de governança ou promoção.
    pub requested_governance_influence: bool,
}

/// Erro fail-closed de violação de isolamento econômico (`ECON_ISOLATION_VIOLATION`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EconomicIsolationError {
    /// Violação canônica `ECON_ISOLATION_VIOLATION` com peso efetivo garantido `0`.
    EconIsolationViolation {
        /// Código canônico (`ECON_ISOLATION_VIOLATION`).
        code: String,
        /// Origem econômica que disparou o bloqueio.
        origin: String,
        /// Motivo objetivo em português do Brasil (`pt-BR`).
        reason: String,
        /// Peso de voto efetivo após o bloqueio (invariante estrita: sempre `0`).
        effective_vote_weight: u64,
    },
}

impl EconomicIsolationError {
    /// Retorna o código canônico `ECON_ISOLATION_VIOLATION`.
    pub fn code(&self) -> &str {
        match self {
            Self::EconIsolationViolation { code, .. } => code.as_str(),
        }
    }

    /// Retorna o peso de voto efetivo associado à rejeição (sempre `0`).
    pub const fn effective_vote_weight(&self) -> u64 {
        match self {
            Self::EconIsolationViolation {
                effective_vote_weight,
                ..
            } => *effective_vote_weight,
        }
    }
}

impl crate::P2CanonicalError for EconomicIsolationError {
    fn p2_canonical_code(&self) -> crate::P2CanonicalErrorCode {
        match self {
            Self::EconIsolationViolation { .. } => {
                crate::P2CanonicalErrorCode::EconIsolationViolation
            }
        }
    }
}

impl fmt::Display for EconomicIsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EconIsolationViolation {
                code,
                origin,
                reason,
                effective_vote_weight,
            } => write!(
                f,
                "{code}: origem={origin}; peso_efetivo={effective_vote_weight}; {reason}"
            ),
        }
    }
}

impl std::error::Error for EconomicIsolationError {}

/// Veredito determinístico de admissão para payloads estritamente de provisão de recursos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EconomicIsolationVerdict {
    /// Indica se o payload foi admitido exclusivamente para provisão de recursos.
    pub allowed: bool,
    /// Tag canônica confirmada (`RESOURCE_PROVISIONING_ONLY`).
    pub isolation_tag: String,
    /// Peso de voto efetivo garantido pela invariante `FC-07` (sempre `0`).
    pub effective_vote_weight: u64,
    /// Superfície de governança (sempre `None` quando permitido).
    pub target_surface: Option<GovernanceTargetSurface>,
}

/// Interface canônica do guardião fail-closed de isolamento econômico (`FC-07` / `ADV-SA-09`).
pub trait EconomicIsolationGuard: Send + Sync {
    /// Valida que um payload econômico/billing/DePIN carrega a tag obrigatória
    /// `RESOURCE_PROVISIONING_ONLY`, respeita `vote_weight == 0` e não tenta
    /// influenciar governança ou promoção de modelos.
    fn enforce_resource_provisioning_only(
        &self,
        payload: &EconomicProvisioningPayload,
    ) -> Result<EconomicIsolationVerdict, EconomicIsolationError>;

    /// Receptor de admissão de voto de governança (`L7`, `L10 Quórum`, ativação):
    /// deve rejeitar em modo fail-closed com `ECON_ISOLATION_VIOLATION` qualquer
    /// payload de origem econômica/billing/DePIN, garantindo peso efetivo `0`.
    fn admit_governance_vote(
        &self,
        target: GovernanceTargetSurface,
        payload: &EconomicProvisioningPayload,
    ) -> Result<u64, EconomicIsolationError>;

    /// Receptor de admissão de promoção no `ModelRegistry`:
    /// deve rejeitar em modo fail-closed com `ECON_ISOLATION_VIOLATION` qualquer
    /// payload de origem econômica/billing/DePIN, garantindo peso efetivo `0`.
    fn admit_model_registry_promotion(
        &self,
        model_id: &str,
        payload: &EconomicProvisioningPayload,
    ) -> Result<u64, EconomicIsolationError>;
}

/// Guardião fail-closed canônico de isolamento econômico (`FC-07` / `ADV-SA-09`).
///
/// Garante que qualquer payload econômico, de faturamento (`vuRjRlhmN9M` / `billing`),
/// stake/pagamento ou DePIN opere estritamente sob `RESOURCE_PROVISIONING_ONLY` com
/// `vote_weight == 0`, bloqueando com `ECON_ISOLATION_VIOLATION` qualquer tentativa
/// de influenciar governança (`L7`, `L10 Quórum`, ativação) ou promoção no `ModelRegistry`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FailClosedEconomicIsolationGuard;

impl FailClosedEconomicIsolationGuard {
    fn violation(
        origin: &EconomicPayloadOrigin,
        reason: impl Into<String>,
    ) -> EconomicIsolationError {
        EconomicIsolationError::EconIsolationViolation {
            code: ECON_ISOLATION_VIOLATION_CODE.to_string(),
            origin: origin.as_str().to_string(),
            reason: reason.into(),
            effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
        }
    }
}

impl EconomicIsolationGuard for FailClosedEconomicIsolationGuard {
    fn enforce_resource_provisioning_only(
        &self,
        payload: &EconomicProvisioningPayload,
    ) -> Result<EconomicIsolationVerdict, EconomicIsolationError> {
        if payload.origin.as_str().trim().is_empty() {
            return Err(Self::violation(
                &payload.origin,
                "origem econômica vazia rejeitada em modo fail-closed",
            ));
        }

        if payload.source_ref.trim().is_empty() {
            return Err(Self::violation(
                &payload.origin,
                "referência auditável (source_ref) ausente em payload econômico",
            ));
        }

        if payload.isolation_tag.as_deref() != Some(ECON_ISOLATION_TAG) {
            return Err(Self::violation(
                &payload.origin,
                format!(
                    "tag obrigatória {ECON_ISOLATION_TAG} ausente ou inválida (recebido: {:?})",
                    payload.isolation_tag
                ),
            ));
        }

        if payload.vote_weight != ECON_ISOLATION_REQUIRED_VOTE_WEIGHT {
            return Err(Self::violation(
                &payload.origin,
                format!(
                    "invariante FC-07 violada: vote_weight deve ser 0 para payloads econômicos/billing/DePIN (recebido: {})",
                    payload.vote_weight
                ),
            ));
        }

        if payload.requested_governance_influence || payload.target_surface.is_some() {
            let surface = payload
                .target_surface
                .map(GovernanceTargetSurface::as_str)
                .unwrap_or("GOVERNANCE_UNSPECIFIED");
            return Err(Self::violation(
                &payload.origin,
                format!(
                    "payload econômico/billing/DePIN não pode influenciar superfície de governança ou registro ({surface})"
                ),
            ));
        }

        Ok(EconomicIsolationVerdict {
            allowed: true,
            isolation_tag: ECON_ISOLATION_TAG.to_string(),
            effective_vote_weight: ECON_ISOLATION_REQUIRED_VOTE_WEIGHT,
            target_surface: None,
        })
    }

    fn admit_governance_vote(
        &self,
        target: GovernanceTargetSurface,
        payload: &EconomicProvisioningPayload,
    ) -> Result<u64, EconomicIsolationError> {
        let mut reason = format!(
            "fronteira ECON -.-> V4 bloqueada em {}: payloads econômicos/billing/DePIN (origem={}) possuem peso de voto estritamente 0 e não podem participar de decisões de governança ou quórum",
            target.as_str(),
            payload.origin.as_str()
        );
        if payload.vote_weight != ECON_ISOLATION_REQUIRED_VOTE_WEIGHT {
            reason.push_str(&format!(" (vote_weight declarado={})", payload.vote_weight));
        }
        if payload.isolation_tag.as_deref() != Some(ECON_ISOLATION_TAG) {
            reason.push_str(&format!(
                " (tag obrigatória {ECON_ISOLATION_TAG} ausente/inválida)"
            ));
        }
        Err(Self::violation(&payload.origin, reason))
    }

    fn admit_model_registry_promotion(
        &self,
        model_id: &str,
        payload: &EconomicProvisioningPayload,
    ) -> Result<u64, EconomicIsolationError> {
        let normalized_model = model_id.trim();
        let target_label = if normalized_model.is_empty() {
            "<modelo-nao-informado>"
        } else {
            normalized_model
        };
        Err(Self::violation(
            &payload.origin,
            format!(
                "promoção no ModelRegistry ({target_label}) bloqueada em modo fail-closed: origem econômica/billing/DePIN ({}) com vote_weight={} não pode influenciar promoção de modelo (peso efetivo=0)",
                payload.origin.as_str(),
                payload.vote_weight
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot() -> ConcentrationSnapshot {
        ConcentrationSnapshot {
            snapshot_id: "pol-g1-unit-001".to_string(),
            region: "BR".to_string(),
            sector: "ISIC-J63".to_string(),
            observed_at_utc: "2026-12-24T12:00:00Z".to_string(),
            dimensions: vec![
                DimensionConcentration::from_shares(
                    PowerDimension::BargainingPower,
                    &[6_000, 4_000],
                )
                .unwrap(),
                DimensionConcentration::from_shares(PowerDimension::Data, &[3_334, 3_333, 3_333])
                    .unwrap(),
                DimensionConcentration::from_shares(PowerDimension::Compute, &[8_000, 2_000])
                    .unwrap(),
                DimensionConcentration::from_shares(
                    PowerDimension::Market,
                    &[2_500, 2_500, 2_500, 2_500],
                )
                .unwrap(),
            ],
        }
    }

    #[test]
    fn rejects_unsegmented_global_and_na_codes() {
        for forbidden_region in [
            "global", "GLOBAL", "na", "NA", "001", "all", "ALL", "latam", "apac", "emea", "br",
        ] {
            assert!(
                !is_allowed_region(forbidden_region),
                "região não segmentada ou fora do padrão ISO-3166/UN M49 deve ser rejeitada: {forbidden_region}"
            );
            let mut snap = sample_snapshot();
            snap.region = forbidden_region.to_string();
            assert_eq!(
                snap.validate(),
                Err(PoliticalEconomyError::UnlistedRegion {
                    region: forbidden_region.to_string(),
                })
            );
        }

        for forbidden_sector in [
            "global",
            "na",
            "ALL",
            "ai_foundation",
            "cloud_compute",
            "data_infrastructure",
            "healthcare",
        ] {
            assert!(
                !is_allowed_sector(forbidden_sector),
                "setor não padronizado fora de CNAE/ISIC deve ser rejeitado: {forbidden_sector}"
            );
            let mut snap = sample_snapshot();
            snap.sector = forbidden_sector.to_string();
            assert_eq!(
                snap.validate(),
                Err(PoliticalEconomyError::UnlistedSector {
                    sector: forbidden_sector.to_string(),
                })
            );
        }

        for valid_region in ["BR", "BR-SP", "US", "DE", "419", "150"] {
            assert!(is_allowed_region(valid_region));
        }
        for valid_sector in ["CNAE-6201", "CNAE-6311", "ISIC-J62", "ISIC-J63"] {
            assert!(is_allowed_sector(valid_sector));
        }
    }

    #[test]
    fn hhi_integer_bps_handles_rounding_and_boundaries() {
        assert_eq!(compute_hhi_bps(&[3_334, 3_333, 3_333]), Ok(3_333));
        assert_eq!(compute_hhi_bps(&[2_500, 2_500, 2_500, 2_500]), Ok(2_500));
        assert_eq!(
            compute_hhi_bps(&[]),
            Err(PoliticalEconomyError::EmptyShares)
        );
        assert_eq!(
            compute_hhi_bps(&[10_001]),
            Err(PoliticalEconomyError::OutOfRangeBps {
                field: "shares_bps".to_string(),
                value: 10_001,
            })
        );
    }

    #[test]
    fn hhi_integer_bps_rejects_zero_share_participant() {
        let expected_err = PoliticalEconomyError::OutOfRangeBps {
            field: "shares_bps".to_string(),
            value: 0,
        };
        assert_eq!(compute_hhi_bps(&[10_000, 0]), Err(expected_err.clone()));
        assert_eq!(
            DimensionConcentration::from_shares(PowerDimension::Market, &[10_000, 0]),
            Err(expected_err)
        );
    }

    #[test]
    fn card_is_permutation_invariant_and_rejects_wrong_key_or_duplicates() {
        let key_a = SigningKey::from_bytes(&[11u8; 32]);
        let key_b = SigningKey::from_bytes(&[22u8; 32]);

        let snap_a = sample_snapshot();
        let mut snap_b = sample_snapshot();
        snap_b.dimensions.reverse();

        let card_a = SignedConcentrationCard::issue(&snap_a, "k1", &key_a).unwrap();
        let card_b = SignedConcentrationCard::issue(&snap_b, "k1", &key_a).unwrap();
        assert_eq!(card_a.canonical_json, card_b.canonical_json);
        assert_eq!(card_a.sha256_digest, card_b.sha256_digest);
        assert_eq!(card_a.signature_hex, card_b.signature_hex);
        assert_eq!(card_a.markdown, card_b.markdown);

        assert!(card_a.verify(&key_a.verifying_key()).is_ok());
        assert_eq!(
            card_a.verify(&key_b.verifying_key()),
            Err(PoliticalEconomyError::InvalidSignature)
        );

        let mut dup = sample_snapshot();
        dup.dimensions.push(dup.dimensions[0].clone());
        assert_eq!(
            dup.validate(),
            Err(PoliticalEconomyError::DuplicateDimension {
                dimension: PowerDimension::BargainingPower,
            })
        );
    }
}
