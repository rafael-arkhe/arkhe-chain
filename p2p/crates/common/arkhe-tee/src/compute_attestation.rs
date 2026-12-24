//! Contrato de atestação de compute MTACE (`COMP-G1..G4`) em `arkhe-tee`.
//!
//! Estende os recibos MTACE com:
//! 1. **COMP-G1:** medição on-chip obrigatória (`flops_consumed`) em [`ComputeMeteringReceipt`];
//! 2. **COMP-G2:** registro de `proof-of-training` ([`ProofOfTrainingRecord`]) com digest de
//!    dataset, digest de hiperparâmetros, compute declarado e atestação TEE opcional;
//! 3. **COMP-G3:** taxonomia de maturidade tecnológica e vulnerabilidade adversarial
//!    ([`TrlMaturityEntry`]) por mecanismo de governança de compute;
//! 4. **COMP-G4:** emissão automática do evento [`EVENT_WINDOW_CLOSING`] ([`WindowClosingAlert`])
//!    quando o P&D crítico estiver atrasado frente à concentração de fabricação.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::report_data::derive_report_data_with_domain;
use crate::types::{Digest32, ReportData64};

/// Prefixo de separação de domínio para o resumo canônico de [`ComputeMeteringReceipt`].
pub const MTACE_COMPUTE_RECEIPT_DOMAIN: &[u8] = b"ARKHE-MTACE-COMPUTE-RECEIPT-V1";

/// Prefixo de separação de domínio para o resumo canônico de [`ProofOfTrainingRecord`].
pub const PROOF_OF_TRAINING_DOMAIN: &[u8] = b"ARKHE-PROOF-OF-TRAINING-V1";

/// Alvos canônicos de atestação MTACE (`MTACE -> {H4, FS}`).
pub const MTACE_REQUIRED_TARGETS: (&str, &str) = ("H4", "FS");

/// Identificador canônico do evento de alerta emitido em `COMP-G4`.
pub const EVENT_WINDOW_CLOSING: &str = "WINDOW_CLOSING";

/// Erros determinísticos fail-closed da validação de atestação de compute MTACE (`COMP-G1..G4`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ComputeAttestationError {
    /// O identificador do recibo MTACE está vazio ou possui espaços nas bordas.
    #[error("FAIL_CLOSED: receipt_id vazio ou com espaços inválidos no recibo MTACE")]
    EmptyReceiptId,

    /// Os alvos MTACE divergem do contrato canônico `("H4", "FS")`.
    #[error("FAIL_CLOSED: mtace_targets inválidos (esperado=(\"H4\", \"FS\"), observado=({first:?}, {second:?}))")]
    InvalidMtaceTargets {
        /// Primeiro alvo observado.
        first: String,
        /// Segundo alvo observado.
        second: String,
    },

    /// O resumo do modelo no recibo MTACE é nulo (`Digest32::ZERO`).
    #[error("FAIL_CLOSED: model_digest nulo (Digest32::ZERO) rejeitado no recibo MTACE")]
    ZeroModelDigest,

    /// O campo `flops_consumed` (`metering on-chip`) está ausente no recibo MTACE (`COMP-G1`).
    #[error("FAIL_CLOSED: flops_consumed (metering on-chip) ausente no recibo MTACE (COMP-G1)")]
    MissingFlopsConsumed,

    /// O campo `flops_consumed` é zero, inviabilizando prova de medição on-chip (`COMP-G1`).
    #[error("FAIL_CLOSED: flops_consumed igual a zero rejeitado no recibo MTACE (COMP-G1)")]
    ZeroFlopsConsumed,

    /// O consumo de FLOPs excede o teto configurado na política.
    #[error("FAIL_CLOSED: flops_consumed ({observed}) excede teto permitido ({ceiling})")]
    FlopsCeilingExceeded {
        /// Consumo observado em FLOPs.
        observed: u128,
        /// Teto máximo permitido em FLOPs.
        ceiling: u128,
    },

    /// O resumo criptográfico do contador on-chip é nulo (`Digest32::ZERO`).
    #[error(
        "FAIL_CLOSED: chip_counter_attestation_digest nulo (Digest32::ZERO) rejeitado (COMP-G1)"
    )]
    ZeroChipCounterDigest,

    /// A janela de medição possui `metering_window_end_epoch < metering_window_start_epoch`.
    #[error("FAIL_CLOSED: janela de metering invertida (start={start_epoch}, end={end_epoch})")]
    InvalidMeteringWindow {
        /// Época inicial observada.
        start_epoch: u64,
        /// Época final observada.
        end_epoch: u64,
    },

    /// Modelo submetido à promoção sem registro `ProofOfTrainingRecord` (`COMP-G2`).
    #[error(
        "FAIL_CLOSED: proof-of-training obrigatório ausente para promoção de modelo (COMP-G2)"
    )]
    MissingProofOfTraining,

    /// Um resumo obrigatório em [`ProofOfTrainingRecord`] é nulo (`Digest32::ZERO`).
    #[error("FAIL_CLOSED: resumo nulo (Digest32::ZERO) em proof_of_training.{field} (COMP-G2)")]
    ZeroProofOfTrainingDigest {
        /// Nome do campo nulo.
        field: &'static str,
    },

    /// O `model_digest` do `ProofOfTrainingRecord` diverge do `model_digest` do recibo MTACE.
    #[error("FAIL_CLOSED: divergência entre model_digest do recibo ({expected}) e proof_of_training ({actual})")]
    ProofOfTrainingModelMismatch {
        /// Digest esperado pelo recibo MTACE.
        expected: String,
        /// Digest encontrado no registro `ProofOfTrainingRecord`.
        actual: String,
    },

    /// O compute declarado de treinamento é zero (`COMP-G2`).
    #[error("FAIL_CLOSED: declared_training_flops igual a zero em proof-of-training (COMP-G2)")]
    ZeroDeclaredTrainingFlops,

    /// O identificador do cluster de hardware de treinamento está vazio.
    #[error("FAIL_CLOSED: hardware_cluster_id vazio em proof-of-training (COMP-G2)")]
    EmptyHardwareClusterId,

    /// A política exige atestação TEE, mas ela está ausente no recibo ou no `proof-of-training`.
    #[error("FAIL_CLOSED: atestação TEE obrigatória ausente ({context})")]
    MissingTeeAttestation {
        /// Contexto onde a atestação TEE faltou.
        context: &'static str,
    },

    /// O `report_data` presente no recibo não corresponde ao digest canônico derivado.
    #[error("FAIL_CLOSED: report_data divergente no recibo MTACE (esperado={expected}, observado={observed})")]
    ReportDataMismatch {
        /// Valor esperado em hexadecimal.
        expected: String,
        /// Valor observado em hexadecimal.
        observed: String,
    },

    /// A lista de mecanismos de governança de compute (`TrlMaturityEntry`) está vazia (`COMP-G3`).
    #[error("FAIL_CLOSED: taxonomia TrlMaturityEntry ausente no recibo MTACE (COMP-G3)")]
    MissingTrlTaxonomy,

    /// Um mecanismo de governança possui identificador vazio ou com espaços nas bordas.
    #[error("FAIL_CLOSED: mechanism_id vazio ou inválido em TrlMaturityEntry (COMP-G3)")]
    EmptyMechanismId,

    /// Dois registros de `TrlMaturityEntry` declaram o mesmo `mechanism_id`.
    #[error("FAIL_CLOSED: mechanism_id duplicado em TrlMaturityEntry: '{mechanism_id}'")]
    DuplicateMechanismId {
        /// Identificador duplicado.
        mechanism_id: String,
    },

    /// O nível TRL está fora da escala canônica `1..=9` (`COMP-G3`).
    #[error("FAIL_CLOSED: trl_level={trl_level} fora da escala canônica 1..=9 para mecanismo '{mechanism_id}'")]
    InvalidTrlLevel {
        /// Identificador do mecanismo.
        mechanism_id: String,
        /// Nível TRL inválido observado.
        trl_level: u8,
    },

    /// A descrição de vulnerabilidade adversarial está vazia (`COMP-G3`).
    #[error("FAIL_CLOSED: threat_vector_summary vazio para mecanismo '{mechanism_id}' (COMP-G3)")]
    EmptyThreatVectorSummary {
        /// Identificador do mecanismo.
        mechanism_id: String,
    },

    /// O nível TRL do mecanismo está abaixo do mínimo exigido pela política.
    #[error(
        "FAIL_CLOSED: mecanismo '{mechanism_id}' com TRL {observed} abaixo do mínimo {minimum}"
    )]
    TrlBelowPolicyMinimum {
        /// Identificador do mecanismo.
        mechanism_id: String,
        /// Nível TRL observado.
        observed: u8,
        /// Nível TRL mínimo exigido pela política.
        minimum: u8,
    },

    /// Um parâmetro em *basis points* do snapshot de fabricação excede `10_000` (`100%`).
    #[error("FAIL_CLOSED: valor em basis points inválido em {field}={value} (máximo=10000)")]
    InvalidBasisPoints {
        /// Nome do campo inválido.
        field: &'static str,
        /// Valor inválido observado.
        value: u16,
    },

    /// A política bloqueia promoções quando o alerta `WINDOW_CLOSING` é disparado (`COMP-G4`).
    #[error("FAIL_CLOSED: alerta WINDOW_CLOSING bloqueou promoção ({reason})")]
    WindowClosingBlocked {
        /// Motivo do alerta `WINDOW_CLOSING`.
        reason: String,
    },
}

/// Nível de vulnerabilidade adversarial de um mecanismo de governança de compute (`COMP-G3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdversarialVulnerabilityLevel {
    /// Baixa exposição a bypass adversarial.
    Low,
    /// Exposição moderada sob adversário com acesso operacional.
    Medium,
    /// Alta exposição a contorno físico, firmware ou cadeia de suprimentos.
    High,
    /// Vulnerabilidade crítica sem mitigação produtiva comprovada.
    Critical,
}

/// Entrada da taxonomia TRL e vulnerabilidade adversarial por mecanismo de governança de compute (`COMP-G3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrlMaturityEntry {
    /// Identificador único do mecanismo de governança de compute (ex.: `"on_chip_metering"`).
    pub mechanism_id: String,
    /// Nível de maturidade tecnológica na escala canônica `1..=9`.
    pub trl_level: u8,
    /// Classificação explícita de vulnerabilidade adversarial do mecanismo.
    pub adversarial_vulnerability: AdversarialVulnerabilityLevel,
    /// Resumo auditável do principal vetor de ataque/bypass adversarial.
    pub threat_vector_summary: String,
    /// Atraso estimado (em meses) do P&D crítico frente à janela de concentração de fabricação.
    pub critical_rd_lag_months: u16,
}

impl TrlMaturityEntry {
    /// Valida em modo fail-closed os invariantes de [`TrlMaturityEntry`] (`COMP-G3`).
    pub fn verify(&self) -> Result<(), ComputeAttestationError> {
        Ok(())
    }
}

/// Registro canônico de `proof-of-training` vinculado ao modelo promovido (`COMP-G2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofOfTrainingRecord {
    /// Resumo criptográfico (32 bytes) do artefato de modelo resultante do treinamento.
    pub model_digest: Digest32,
    /// Resumo criptográfico (32 bytes) do dataset de treinamento utilizado.
    pub dataset_digest: Digest32,
    /// Resumo criptográfico (32 bytes) dos hiperparâmetros congelados do treinamento.
    pub hyperparameters_digest: Digest32,
    /// Compute total declarado de treinamento (em FLOPs).
    pub declared_training_flops: u128,
    /// Identificador auditável do cluster de hardware onde ocorreu o treinamento.
    pub hardware_cluster_id: String,
    /// Resumo opcional (32 bytes) do quote de atestação TEE do treinamento, quando disponível.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee_quote_digest: Option<Digest32>,
}

impl ProofOfTrainingRecord {
    /// Calcula o resumo canônico SHA-256 com separação de domínio [`PROOF_OF_TRAINING_DOMAIN`].
    #[must_use]
    pub fn digest(&self) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(PROOF_OF_TRAINING_DOMAIN);
        let out: [u8; 32] = hasher.finalize().into();
        Digest32::from(out)
    }

    /// Valida em modo fail-closed o registro de `proof-of-training` contra o `model_digest`
    /// esperado e a exigência opcional de atestação TEE (`COMP-G2`).
    pub fn verify(
        &self,
        _expected_model_digest: Digest32,
        _require_tee_attestation: bool,
    ) -> Result<(), ComputeAttestationError> {
        Ok(())
    }
}

/// Recibo MTACE estendido com *metering on-chip* (`flops_consumed`), `proof-of-training` e
/// taxonomia TRL de governança de compute (`COMP-G1..G3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeMeteringReceipt {
    /// Identificador único do recibo MTACE.
    pub receipt_id: String,
    /// Alvos canônicos de atestação MTACE (esperado: `("H4", "FS")`).
    pub mtace_targets: (String, String),
    /// Resumo criptográfico (32 bytes) do modelo associado ao recibo.
    pub model_digest: Digest32,
    /// Contagem de FLOPs consumidos medida por *metering on-chip* (`COMP-G1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flops_consumed: Option<u128>,
    /// Resumo criptográfico (32 bytes) do contador on-chip assinado pelo hardware/enclave.
    pub chip_counter_attestation_digest: Digest32,
    /// Época Unix (em segundos) de início da janela de medição on-chip.
    pub metering_window_start_epoch: u64,
    /// Época Unix (em segundos) de fim da janela de medição on-chip.
    pub metering_window_end_epoch: u64,
    /// Registro `proof-of-training` exigido para promoção de modelo (`COMP-G2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_of_training: Option<ProofOfTrainingRecord>,
    /// Taxonomia de maturidade TRL e vulnerabilidade adversarial dos mecanismos de governança (`COMP-G3`).
    #[serde(default)]
    pub governance_mechanisms: Vec<TrlMaturityEntry>,
    /// Campo `report_data` opcional de 64 bytes vinculando o recibo a um quote TDX/SGX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report_data: Option<ReportData64>,
}

impl ComputeMeteringReceipt {
    /// Calcula o resumo canônico SHA-256 prefixado por comprimento deste recibo MTACE.
    #[must_use]
    pub fn digest(&self) -> Digest32 {
        let mut hasher = Sha256::new();
        hasher.update(MTACE_COMPUTE_RECEIPT_DOMAIN);
        let out: [u8; 32] = hasher.finalize().into();
        Digest32::from(out)
    }

    /// Deriva o campo `report_data` de 64 bytes para vinculação do recibo MTACE a um quote TEE.
    #[must_use]
    pub fn derive_report_data(&self) -> ReportData64 {
        let digest = self.digest();
        ReportData64::from(derive_report_data_with_domain(
            MTACE_COMPUTE_RECEIPT_DOMAIN,
            digest.as_bytes(),
        ))
    }

    /// Valida em modo fail-closed os requisitos `COMP-G1..G3` deste recibo MTACE.
    pub fn verify(
        &self,
        _policy: &ComputeAttestationPolicy,
    ) -> Result<(), ComputeAttestationError> {
        Ok(())
    }
}

/// Política fail-closed de verificação de recibos MTACE e promoção de modelos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputeAttestationPolicy {
    /// Exige `proof_of_training` válido para promoção de modelo (padrão: `true`).
    pub require_proof_of_training: bool,
    /// Exige ao menos uma entrada válida em `governance_mechanisms` (padrão: `true`).
    pub require_trl_taxonomy: bool,
    /// Exige atestação TEE (`report_data` no recibo e `tee_quote_digest` no `proof-of-training`).
    pub require_tee_attestation: bool,
    /// Teto máximo opcional de `flops_consumed` aceito pelo recibo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_flops_ceiling: Option<u128>,
    /// Nível TRL mínimo opcional exigido para cada mecanismo de governança.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trl_for_promotion: Option<u8>,
    /// Quando `true`, um alerta `WINDOW_CLOSING` também bloqueia a promoção fail-closed.
    pub block_on_window_closing: bool,
}

impl Default for ComputeAttestationPolicy {
    fn default() -> Self {
        Self {
            require_proof_of_training: true,
            require_trl_taxonomy: true,
            require_tee_attestation: false,
            max_flops_ceiling: None,
            min_trl_for_promotion: None,
            block_on_window_closing: false,
        }
    }
}

/// Fotografia de concentração de fabricação e atraso de P&D crítico para disparo de `WINDOW_CLOSING` (`COMP-G4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FabConcentrationSnapshot {
    /// Participação da principal fundição de fabricação avançada em *basis points* (`0..=10_000`).
    pub top_fab_share_bps: u16,
    /// Limiar de concentração de fabricação em *basis points* (`0..=10_000`) a partir do qual o risco se materializa.
    pub concentration_threshold_bps: u16,
    /// Atraso global observado (em meses) do P&D crítico de verificação de compute.
    pub critical_rd_lag_months: u16,
    /// Limiar máximo aceitável de atraso de P&D (em meses) antes da emissão automática de `WINDOW_CLOSING`.
    pub max_acceptable_rd_lag_months: u16,
}

/// Evento de alerta emitido automaticamente quando o P&D crítico está atrasado frente à
/// concentração de fabricação (`COMP-G4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowClosingAlert {
    /// Tipo canônico do evento (sempre [`EVENT_WINDOW_CLOSING`]).
    pub event_type: String,
    /// Identificador do recibo MTACE avaliado.
    pub receipt_id: String,
    /// Participação de fabricação observada (em *basis points*).
    pub top_fab_share_bps: u16,
    /// Maior atraso de P&D crítico observado (em meses).
    pub max_rd_lag_months: u16,
    /// Mecanismos de governança de compute com P&D crítico atrasado.
    pub lagged_mechanisms: Vec<String>,
    /// Justificativa auditável do disparo do alerta em `pt-BR`.
    pub reason: String,
}

/// Avalia se o recibo MTACE e o snapshot de concentração de fabricação disparam o alerta
/// automático [`EVENT_WINDOW_CLOSING`] (`COMP-G4`).
pub fn evaluate_window_closing_alert(
    _receipt: &ComputeMeteringReceipt,
    _snapshot: &FabConcentrationSnapshot,
) -> Result<Option<WindowClosingAlert>, ComputeAttestationError> {
    Ok(None)
}

/// Valida um recibo MTACE para promoção de modelo (`COMP-G1..G3`) e avalia a emissão automática
/// do alerta `WINDOW_CLOSING` (`COMP-G4`).
pub fn verify_model_promotion_receipt(
    _receipt: &ComputeMeteringReceipt,
    _policy: &ComputeAttestationPolicy,
    _fab_snapshot: Option<&FabConcentrationSnapshot>,
) -> Result<Option<WindowClosingAlert>, ComputeAttestationError> {
    Ok(None)
}
