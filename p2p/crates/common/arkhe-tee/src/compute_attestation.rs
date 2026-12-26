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

use std::collections::HashSet;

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

    /// O `model_digest` do recibo MTACE diverge do modelo atestado ou esperado em runtime.
    #[error("FAIL_CLOSED: divergência entre model_digest do recibo MTACE ({actual}) e modelo atestado ({expected})")]
    ModelDigestMismatch {
        /// Digest esperado pelo `ModelAttestation` ou por `ModelAttestationPolicy.expected_model_digest`.
        expected: String,
        /// Digest encontrado no recibo MTACE.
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

    /// A política exige bloqueio em `WINDOW_CLOSING` (`block_on_window_closing = true`),
    /// mas o cliente omitiu `fab_concentration_snapshot` (`COMP-G4`).
    #[error(
        "FAIL_CLOSED: fab_concentration_snapshot obrigatório ausente com block_on_window_closing=true (COMP-G4)"
    )]
    MissingFabConcentrationSnapshot,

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
        if self.mechanism_id.is_empty() || self.mechanism_id.trim() != self.mechanism_id {
            return Err(ComputeAttestationError::EmptyMechanismId);
        }
        if !(1..=9).contains(&self.trl_level) {
            return Err(ComputeAttestationError::InvalidTrlLevel {
                mechanism_id: self.mechanism_id.clone(),
                trl_level: self.trl_level,
            });
        }
        if self.threat_vector_summary.is_empty()
            || self.threat_vector_summary.trim() != self.threat_vector_summary
        {
            return Err(ComputeAttestationError::EmptyThreatVectorSummary {
                mechanism_id: self.mechanism_id.clone(),
            });
        }
        Ok(())
    }

    const fn vulnerability_tag(&self) -> u8 {
        match self.adversarial_vulnerability {
            AdversarialVulnerabilityLevel::Low => 1,
            AdversarialVulnerabilityLevel::Medium => 2,
            AdversarialVulnerabilityLevel::High => 3,
            AdversarialVulnerabilityLevel::Critical => 4,
        }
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
        update_len_prefixed(&mut hasher, self.model_digest.as_bytes());
        update_len_prefixed(&mut hasher, self.dataset_digest.as_bytes());
        update_len_prefixed(&mut hasher, self.hyperparameters_digest.as_bytes());
        hasher.update(self.declared_training_flops.to_le_bytes());
        update_len_prefixed(&mut hasher, self.hardware_cluster_id.as_bytes());
        match self.tee_quote_digest {
            Some(tee_digest) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, tee_digest.as_bytes());
            }
            None => {
                hasher.update([0u8]);
            }
        }
        let out: [u8; 32] = hasher.finalize().into();
        Digest32::from(out)
    }

    /// Valida em modo fail-closed o registro de `proof-of-training` contra o `model_digest`
    /// esperado e a exigência opcional de atestação TEE (`COMP-G2`).
    pub fn verify(
        &self,
        expected_model_digest: Digest32,
        require_tee_attestation: bool,
    ) -> Result<(), ComputeAttestationError> {
        if self.model_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroProofOfTrainingDigest {
                field: "model_digest",
            });
        }
        if self.model_digest != expected_model_digest {
            return Err(ComputeAttestationError::ProofOfTrainingModelMismatch {
                expected: expected_model_digest.to_hex(),
                actual: self.model_digest.to_hex(),
            });
        }
        if self.dataset_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroProofOfTrainingDigest {
                field: "dataset_digest",
            });
        }
        if self.hyperparameters_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroProofOfTrainingDigest {
                field: "hyperparameters_digest",
            });
        }
        if self.declared_training_flops == 0 {
            return Err(ComputeAttestationError::ZeroDeclaredTrainingFlops);
        }
        if self.hardware_cluster_id.is_empty()
            || self.hardware_cluster_id.trim() != self.hardware_cluster_id
        {
            return Err(ComputeAttestationError::EmptyHardwareClusterId);
        }
        match self.tee_quote_digest {
            Some(digest) if digest.is_zero() => {
                return Err(ComputeAttestationError::ZeroProofOfTrainingDigest {
                    field: "tee_quote_digest",
                });
            }
            None if require_tee_attestation => {
                return Err(ComputeAttestationError::MissingTeeAttestation {
                    context: "proof_of_training.tee_quote_digest",
                });
            }
            _ => {}
        }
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
        update_len_prefixed(&mut hasher, self.receipt_id.trim().as_bytes());
        update_len_prefixed(&mut hasher, self.mtace_targets.0.trim().as_bytes());
        update_len_prefixed(&mut hasher, self.mtace_targets.1.trim().as_bytes());
        update_len_prefixed(&mut hasher, self.model_digest.as_bytes());
        match self.flops_consumed {
            Some(flops) => {
                hasher.update([1u8]);
                hasher.update(flops.to_le_bytes());
            }
            None => {
                hasher.update([0u8]);
            }
        }
        update_len_prefixed(&mut hasher, self.chip_counter_attestation_digest.as_bytes());
        hasher.update(self.metering_window_start_epoch.to_le_bytes());
        hasher.update(self.metering_window_end_epoch.to_le_bytes());
        match &self.proof_of_training {
            Some(pot) => {
                hasher.update([1u8]);
                update_len_prefixed(&mut hasher, pot.digest().as_bytes());
            }
            None => {
                hasher.update([0u8]);
            }
        }
        let mech_count = u64::try_from(self.governance_mechanisms.len()).unwrap_or(u64::MAX);
        hasher.update(mech_count.to_le_bytes());
        for entry in &self.governance_mechanisms {
            update_len_prefixed(&mut hasher, entry.mechanism_id.trim().as_bytes());
            hasher.update([entry.trl_level, entry.vulnerability_tag()]);
            update_len_prefixed(&mut hasher, entry.threat_vector_summary.as_bytes());
            hasher.update(entry.critical_rd_lag_months.to_le_bytes());
        }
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
    pub fn verify(&self, policy: &ComputeAttestationPolicy) -> Result<(), ComputeAttestationError> {
        if self.receipt_id.is_empty() || self.receipt_id.trim() != self.receipt_id {
            return Err(ComputeAttestationError::EmptyReceiptId);
        }

        if (self.mtace_targets.0.as_str(), self.mtace_targets.1.as_str()) != MTACE_REQUIRED_TARGETS
        {
            return Err(ComputeAttestationError::InvalidMtaceTargets {
                first: self.mtace_targets.0.clone(),
                second: self.mtace_targets.1.clone(),
            });
        }

        if self.model_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroModelDigest);
        }

        // COMP-G1: metering on-chip obrigatório e estritamente positivo.
        let flops = match self.flops_consumed {
            Some(0) => return Err(ComputeAttestationError::ZeroFlopsConsumed),
            Some(v) => v,
            None => return Err(ComputeAttestationError::MissingFlopsConsumed),
        };
        if let Some(ceiling) = policy.max_flops_ceiling {
            if flops > ceiling {
                return Err(ComputeAttestationError::FlopsCeilingExceeded {
                    observed: flops,
                    ceiling,
                });
            }
        }

        if self.chip_counter_attestation_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroChipCounterDigest);
        }

        if self.metering_window_end_epoch < self.metering_window_start_epoch {
            return Err(ComputeAttestationError::InvalidMeteringWindow {
                start_epoch: self.metering_window_start_epoch,
                end_epoch: self.metering_window_end_epoch,
            });
        }

        // COMP-G2: proof-of-training obrigatório para promoção de modelo.
        match &self.proof_of_training {
            Some(pot) => pot.verify(self.model_digest, policy.require_tee_attestation)?,
            None if policy.require_proof_of_training => {
                return Err(ComputeAttestationError::MissingProofOfTraining);
            }
            None => {}
        }

        // COMP-G3: taxonomia TRL e vulnerabilidade adversarial por mecanismo de governança.
        if policy.require_trl_taxonomy && self.governance_mechanisms.is_empty() {
            return Err(ComputeAttestationError::MissingTrlTaxonomy);
        }
        let mut seen_mechanisms = HashSet::with_capacity(self.governance_mechanisms.len());
        for entry in &self.governance_mechanisms {
            entry.verify()?;
            if !seen_mechanisms.insert(entry.mechanism_id.as_str()) {
                return Err(ComputeAttestationError::DuplicateMechanismId {
                    mechanism_id: entry.mechanism_id.clone(),
                });
            }
            if let Some(min_trl) = policy.min_trl_for_promotion {
                if entry.trl_level < min_trl {
                    return Err(ComputeAttestationError::TrlBelowPolicyMinimum {
                        mechanism_id: entry.mechanism_id.clone(),
                        observed: entry.trl_level,
                        minimum: min_trl,
                    });
                }
            }
        }

        // Vínculo opcional/obrigatório de report_data TEE.
        match self.report_data {
            Some(observed) => {
                let expected = self.derive_report_data();
                if observed != expected {
                    return Err(ComputeAttestationError::ReportDataMismatch {
                        expected: expected.to_hex(),
                        observed: observed.to_hex(),
                    });
                }
            }
            None if policy.require_tee_attestation => {
                return Err(ComputeAttestationError::MissingTeeAttestation {
                    context: "compute_metering_receipt.report_data",
                });
            }
            None => {}
        }

        Ok(())
    }

    /// Verifica em modo fail-closed se `self.model_digest` coincide com o `expected_model_digest`
    /// do modelo atestado em runtime (`ModelAttestation.base_model_sha256` ou
    /// `ModelAttestationPolicy.expected_model_digest`).
    pub fn verify_model_digest_binding(
        &self,
        expected_model_digest: Digest32,
    ) -> Result<(), ComputeAttestationError> {
        if expected_model_digest.is_zero() {
            return Err(ComputeAttestationError::ZeroModelDigest);
        }
        if self.model_digest != expected_model_digest {
            return Err(ComputeAttestationError::ModelDigestMismatch {
                expected: expected_model_digest.to_hex(),
                actual: self.model_digest.to_hex(),
            });
        }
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
    /// Quando `true`, exige `fab_concentration_snapshot` em modo fail-closed e bloqueia a promoção
    /// se o alerta `WINDOW_CLOSING` for disparado (`COMP-G4`).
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
    receipt: &ComputeMeteringReceipt,
    snapshot: &FabConcentrationSnapshot,
) -> Result<Option<WindowClosingAlert>, ComputeAttestationError> {
    if snapshot.top_fab_share_bps > 10_000 {
        return Err(ComputeAttestationError::InvalidBasisPoints {
            field: "top_fab_share_bps",
            value: snapshot.top_fab_share_bps,
        });
    }
    if snapshot.concentration_threshold_bps > 10_000 {
        return Err(ComputeAttestationError::InvalidBasisPoints {
            field: "concentration_threshold_bps",
            value: snapshot.concentration_threshold_bps,
        });
    }

    let max_mechanism_lag = receipt
        .governance_mechanisms
        .iter()
        .map(|entry| entry.critical_rd_lag_months)
        .max()
        .unwrap_or(0);
    let effective_rd_lag = snapshot.critical_rd_lag_months.max(max_mechanism_lag);

    if snapshot.top_fab_share_bps >= snapshot.concentration_threshold_bps
        && effective_rd_lag > snapshot.max_acceptable_rd_lag_months
    {
        let lagged_mechanisms: Vec<String> = receipt
            .governance_mechanisms
            .iter()
            .filter(|entry| {
                entry.critical_rd_lag_months > snapshot.max_acceptable_rd_lag_months
                    || (entry.trl_level <= 4
                        && matches!(
                            entry.adversarial_vulnerability,
                            AdversarialVulnerabilityLevel::High
                                | AdversarialVulnerabilityLevel::Critical
                        ))
            })
            .map(|entry| entry.mechanism_id.clone())
            .collect();

        let reason = format!(
            "P&D crítico atrasado ({effective_rd_lag} meses > limite {} meses) frente à concentração de fabricação ({} bps >= {} bps)",
            snapshot.max_acceptable_rd_lag_months,
            snapshot.top_fab_share_bps,
            snapshot.concentration_threshold_bps,
        );

        return Ok(Some(WindowClosingAlert {
            event_type: EVENT_WINDOW_CLOSING.to_string(),
            receipt_id: receipt.receipt_id.clone(),
            top_fab_share_bps: snapshot.top_fab_share_bps,
            max_rd_lag_months: effective_rd_lag,
            lagged_mechanisms,
            reason,
        }));
    }

    Ok(None)
}

/// Valida um recibo MTACE para promoção de modelo (`COMP-G1..G3`) e avalia a emissão automática
/// do alerta `WINDOW_CLOSING` (`COMP-G4`).
///
/// Em modo bloqueante (`policy.block_on_window_closing == true`), `fab_snapshot: None` é
/// rejeitado em modo *fail-closed* com [`ComputeAttestationError::MissingFabConcentrationSnapshot`],
/// impedindo o contorno da avaliação de `WINDOW_CLOSING` por omissão do snapshot.
pub fn verify_model_promotion_receipt(
    receipt: &ComputeMeteringReceipt,
    policy: &ComputeAttestationPolicy,
    fab_snapshot: Option<&FabConcentrationSnapshot>,
) -> Result<Option<WindowClosingAlert>, ComputeAttestationError> {
    receipt.verify(policy)?;
    let Some(snapshot) = fab_snapshot else {
        if policy.block_on_window_closing {
            return Err(ComputeAttestationError::MissingFabConcentrationSnapshot);
        }
        return Ok(None);
    };
    let alert = evaluate_window_closing_alert(receipt, snapshot)?;
    if policy.block_on_window_closing {
        if let Some(ref triggered) = alert {
            return Err(ComputeAttestationError::WindowClosingBlocked {
                reason: triggered.reason.clone(),
            });
        }
    }
    Ok(alert)
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> Digest32 {
        Digest32::from([byte; 32])
    }

    fn sample_receipt() -> ComputeMeteringReceipt {
        let model_digest = sample_digest(0x21);
        let mut receipt = ComputeMeteringReceipt {
            receipt_id: "mtace-unit-0001".to_string(),
            mtace_targets: ("H4".to_string(), "FS".to_string()),
            model_digest,
            flops_consumed: Some(1_000_000_000_000u128),
            chip_counter_attestation_digest: sample_digest(0x22),
            metering_window_start_epoch: 1_800_000_000,
            metering_window_end_epoch: 1_800_000_600,
            proof_of_training: Some(ProofOfTrainingRecord {
                model_digest,
                dataset_digest: sample_digest(0x23),
                hyperparameters_digest: sample_digest(0x24),
                declared_training_flops: 50_000_000_000_000u128,
                hardware_cluster_id: "cluster-tee-01".to_string(),
                tee_quote_digest: Some(sample_digest(0x25)),
            }),
            governance_mechanisms: vec![TrlMaturityEntry {
                mechanism_id: "on_chip_metering".to_string(),
                trl_level: 6,
                adversarial_vulnerability: AdversarialVulnerabilityLevel::Medium,
                threat_vector_summary: "risco de adulteração de firmware fora do enclave"
                    .to_string(),
                critical_rd_lag_months: 8,
            }],
            report_data: None,
        };
        receipt.report_data = Some(receipt.derive_report_data());
        receipt
    }

    #[test]
    fn rejects_invalid_mtace_targets_and_inverted_window() {
        let policy = ComputeAttestationPolicy::default();

        let mut bad_targets = sample_receipt();
        bad_targets.mtace_targets = ("H4".to_string(), "UNKNOWN".to_string());
        bad_targets.report_data = Some(bad_targets.derive_report_data());
        assert!(matches!(
            bad_targets.verify(&policy),
            Err(ComputeAttestationError::InvalidMtaceTargets { .. })
        ));

        let mut inverted = sample_receipt();
        inverted.metering_window_start_epoch = 200;
        inverted.metering_window_end_epoch = 100;
        inverted.report_data = Some(inverted.derive_report_data());
        assert!(matches!(
            inverted.verify(&policy),
            Err(ComputeAttestationError::InvalidMeteringWindow { .. })
        ));
    }

    #[test]
    fn enforces_tee_attestation_and_report_data_binding() {
        let tee_policy = ComputeAttestationPolicy {
            require_tee_attestation: true,
            ..ComputeAttestationPolicy::default()
        };

        let mut no_report_data = sample_receipt();
        no_report_data.report_data = None;
        assert!(matches!(
            no_report_data.verify(&tee_policy),
            Err(ComputeAttestationError::MissingTeeAttestation {
                context: "compute_metering_receipt.report_data"
            })
        ));

        let mut tampered_rd = sample_receipt();
        tampered_rd.report_data = Some(ReportData64::from([0xffu8; 64]));
        assert!(matches!(
            tampered_rd.verify(&tee_policy),
            Err(ComputeAttestationError::ReportDataMismatch { .. })
        ));

        let mut no_pot_tee = sample_receipt();
        no_pot_tee
            .proof_of_training
            .as_mut()
            .unwrap()
            .tee_quote_digest = None;
        no_pot_tee.report_data = Some(no_pot_tee.derive_report_data());
        assert!(matches!(
            no_pot_tee.verify(&tee_policy),
            Err(ComputeAttestationError::MissingTeeAttestation {
                context: "proof_of_training.tee_quote_digest"
            })
        ));
    }

    #[test]
    fn rejects_duplicate_mechanism_trl_below_minimum_and_invalid_bps() {
        let mut dup = sample_receipt();
        let entry = dup.governance_mechanisms[0].clone();
        dup.governance_mechanisms.push(entry);
        dup.report_data = Some(dup.derive_report_data());
        assert!(matches!(
            dup.verify(&ComputeAttestationPolicy::default()),
            Err(ComputeAttestationError::DuplicateMechanismId { .. })
        ));

        let strict_trl_policy = ComputeAttestationPolicy {
            min_trl_for_promotion: Some(7),
            ..ComputeAttestationPolicy::default()
        };
        assert!(matches!(
            sample_receipt().verify(&strict_trl_policy),
            Err(ComputeAttestationError::TrlBelowPolicyMinimum {
                observed: 6,
                minimum: 7,
                ..
            })
        ));

        let bad_snapshot = FabConcentrationSnapshot {
            top_fab_share_bps: 10_001,
            concentration_threshold_bps: 7_000,
            critical_rd_lag_months: 15,
            max_acceptable_rd_lag_months: 12,
        };
        assert!(matches!(
            evaluate_window_closing_alert(&sample_receipt(), &bad_snapshot),
            Err(ComputeAttestationError::InvalidBasisPoints {
                field: "top_fab_share_bps",
                value: 10_001
            })
        ));
    }

    #[test]
    fn enforces_flops_ceiling() {
        let policy = ComputeAttestationPolicy {
            max_flops_ceiling: Some(500_000_000_000u128),
            ..ComputeAttestationPolicy::default()
        };
        assert!(matches!(
            sample_receipt().verify(&policy),
            Err(ComputeAttestationError::FlopsCeilingExceeded {
                observed: 1_000_000_000_000,
                ceiling: 500_000_000_000
            })
        ));
    }

    #[test]
    fn rejects_model_digest_binding_mismatch_and_zero_expected_digest() {
        let receipt = sample_receipt();
        receipt
            .verify_model_digest_binding(receipt.model_digest)
            .expect("digest idêntico deve passar");

        let other_model = sample_digest(0x99);
        assert!(matches!(
            receipt.verify_model_digest_binding(other_model),
            Err(ComputeAttestationError::ModelDigestMismatch {
                ref expected,
                ref actual,
            }) if expected == &other_model.to_hex() && actual == &receipt.model_digest.to_hex()
        ));

        assert!(matches!(
            receipt.verify_model_digest_binding(Digest32::ZERO),
            Err(ComputeAttestationError::ZeroModelDigest)
        ));
    }
}
