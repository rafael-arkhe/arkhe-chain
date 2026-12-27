//! Aprendiz afim de referência e contrato de commit atômico de checkpoints de
//! convergência RSI utilizados pelo adaptador de avaliação em `arkhe-agent`.

use crate::verified_plan::WorkloadProvenanceManifest;
use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Versão canônica do esquema de checkpoint de convergência RSI.
pub const RSI_CHECKPOINT_SCHEMA_VERSION: &str = "arkhe/rsi-convergence-checkpoint/v1";

/// Domínio criptográfico BLAKE3 para o payload canônico de checkpoint RSI.
pub const RSI_CHECKPOINT_DOMAIN: &[u8] = b"AKG:RSI:CHECKPOINT:v1\0";

/// Domínio criptográfico BLAKE3 para o recibo verificável de rollback.
pub const RSI_CHECKPOINT_ROLLBACK_DOMAIN: &[u8] = b"AKG:RSI:CHECKPOINT:ROLLBACK:v1\0";

/// Limite superior canônico em basis points (`10_000` = 100%).
pub const MAX_SCORE_BPS: u16 = 10_000;

/// Limite superior canônico do Brier score em partes por milhão (`1_000_000` = 1.0).
pub const MAX_BRIER_PPM: u32 = 1_000_000;

/// Preditor afim determinístico usado pelo adaptador de avaliação caixa-preta.
pub fn predict(task: &Value) -> Option<i64> {
    let examples = task["examples"].as_array()?;
    if examples.len() < 2 {
        return None;
    }
    let (x0, y0, x1, y1, query) = (
        examples[0][0].as_i64()?,
        examples[0][1].as_i64()?,
        examples[1][0].as_i64()?,
        examples[1][1].as_i64()?,
        task["query"].as_i64()?,
    );
    if x1 == x0 || (y1 - y0) % (x1 - x0) != 0 {
        return None;
    }
    let slope = (y1 - y0) / (x1 - x0);
    let intercept = y0 - slope * x0;
    if examples.iter().any(|pair| {
        pair[0]
            .as_i64()
            .zip(pair[1].as_i64())
            .is_none_or(|(x, y)| slope * x + intercept != y)
    }) {
        return None;
    }
    Some(slope * query + intercept)
}

/// Modo de recursão de seleção de candidatos de harness avaliado pelo portão anti-regressão.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessSelectionMode {
    /// Seleção paralela (melhor entre N candidatos independentes contra a baseline ativa).
    Parallel,
    /// Seleção sequencial (propagação iterativa de restrições sobre candidatos encadeados).
    Sequential,
}

impl fmt::Display for HarnessSelectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parallel => write!(f, "parallel"),
            Self::Sequential => write!(f, "sequential"),
        }
    }
}

/// Erro determinístico de regressão de candidato de harness abaixo da baseline ativa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectionRegressionError {
    /// Modo de recursão de seleção (`parallel` ou `sequential`).
    pub selection_mode: HarnessSelectionMode,
    /// Identificador do checkpoint baseline ativo.
    pub baseline_checkpoint_id: String,
    /// Identificador do checkpoint candidato rejeitado.
    pub candidate_checkpoint_id: String,
    /// Pontuação de convergência da baseline ativa (`0..=10_000`).
    pub baseline_convergence_score_bps: u16,
    /// Pontuação de convergência do candidato (`0..=10_000`).
    pub candidate_convergence_score_bps: u16,
    /// Brier score da baseline ativa em ppm (`0..=1_000_000`; menor é melhor).
    pub baseline_brier_score_ppm: u32,
    /// Brier score do candidato em ppm (`0..=1_000_000`; menor é melhor).
    pub candidate_brier_score_ppm: u32,
    /// Motivo determinístico da regressão detectada.
    pub reason: String,
}

impl SelectionRegressionError {
    /// Código estruturado estável para telemetria e auditoria de regressão de seleção.
    pub const fn reason_code(&self) -> &'static str {
        "selection_regression_below_baseline"
    }
}

impl fmt::Display for SelectionRegressionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "regressão de seleção ({}) abaixo da baseline '{}': candidato '{}' ({}; convergence {} bps vs baseline {} bps; brier {} ppm vs baseline {} ppm)",
            self.selection_mode,
            self.baseline_checkpoint_id,
            self.candidate_checkpoint_id,
            self.reason,
            self.candidate_convergence_score_bps,
            self.baseline_convergence_score_bps,
            self.candidate_brier_score_ppm,
            self.baseline_brier_score_ppm
        )
    }
}

impl std::error::Error for SelectionRegressionError {}

/// Veredito tipado de seleção comparativa de candidatos de harness contra a baseline ativa.
#[must_use = "o veredito de seleção de harness deve ser verificado antes da promoção"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSelectionVerdict {
    /// Modo de recursão utilizado (`parallel` ou `sequential`).
    pub mode: HarnessSelectionMode,
    /// Quantidade de candidatos avaliados na rodada de seleção.
    pub evaluated_candidates: usize,
    /// Identificador da baseline ativa contra a qual os candidatos foram comparados.
    pub baseline_checkpoint_id: String,
    /// Digest BLAKE3 da baseline ativa.
    pub baseline_digest: Digest32,
    /// Identificador do candidato selecionado sem regressão.
    pub selected_checkpoint_id: String,
    /// Digest BLAKE3 do candidato selecionado.
    pub selected_digest: Digest32,
    /// Margem de `convergence_score_bps` em relação à baseline (`>= 0`).
    pub convergence_delta_bps: i32,
    /// Redução de `brier_score_ppm` em relação à baseline (`>= 0`; positivo indica melhora).
    pub brier_improvement_ppm: i64,
}

/// Portão tipado anti-regressão para seleção paralela e sequencial de candidatos de harness.
#[derive(Debug, Default, Clone, Copy)]
pub struct SelectionRegressionGuard;

/// Valida em modo fail-closed que o checkpoint candidato não regride abaixo da baseline ativa
/// em checagens determinísticas (`convergence_score_bps` e `brier_score_ppm`).
pub fn validate_no_baseline_regression(
    baseline: &RsiConvergenceCheckpoint,
    candidate: &RsiConvergenceCheckpoint,
    selection_mode: HarnessSelectionMode,
) -> Result<HarnessSelectionVerdict, SelectionRegressionError> {
    let convergence_regressed = candidate.convergence_score_bps < baseline.convergence_score_bps;
    let brier_regressed = candidate.brier_score_ppm > baseline.brier_score_ppm;

    if convergence_regressed || brier_regressed {
        let reason = match (convergence_regressed, brier_regressed) {
            (true, true) => {
                "convergence_score_bps_below_baseline_and_brier_score_ppm_above_baseline"
            }
            (true, false) => "convergence_score_bps_below_baseline",
            (false, true) => "brier_score_ppm_above_baseline",
            (false, false) => unreachable!(),
        };
        return Err(SelectionRegressionError {
            selection_mode,
            baseline_checkpoint_id: baseline.checkpoint_id.clone(),
            candidate_checkpoint_id: candidate.checkpoint_id.clone(),
            baseline_convergence_score_bps: baseline.convergence_score_bps,
            candidate_convergence_score_bps: candidate.convergence_score_bps,
            baseline_brier_score_ppm: baseline.brier_score_ppm,
            candidate_brier_score_ppm: candidate.brier_score_ppm,
            reason: reason.to_owned(),
        });
    }

    Ok(HarnessSelectionVerdict {
        mode: selection_mode,
        evaluated_candidates: 1,
        baseline_checkpoint_id: baseline.checkpoint_id.clone(),
        baseline_digest: baseline.payload_digest,
        selected_checkpoint_id: candidate.checkpoint_id.clone(),
        selected_digest: candidate.payload_digest,
        convergence_delta_bps: i32::from(candidate.convergence_score_bps)
            - i32::from(baseline.convergence_score_bps),
        brier_improvement_ppm: i64::from(baseline.brier_score_ppm)
            - i64::from(candidate.brier_score_ppm),
    })
}

impl SelectionRegressionGuard {
    /// Valida um único candidato contra a baseline ativa sob o modo de seleção informado.
    pub fn validate_no_baseline_regression(
        baseline: &RsiConvergenceCheckpoint,
        candidate: &RsiConvergenceCheckpoint,
        selection_mode: HarnessSelectionMode,
    ) -> Result<HarnessSelectionVerdict, SelectionRegressionError> {
        validate_no_baseline_regression(baseline, candidate, selection_mode)
    }

    /// Seleciona deterministicamente o melhor candidato em recursão paralela e bloqueia em modo
    /// fail-closed caso até mesmo o melhor candidato regrida abaixo da baseline ativa.
    pub fn select_parallel<'a>(
        baseline: &RsiConvergenceCheckpoint,
        candidates: &'a [RsiConvergenceCheckpoint],
    ) -> Result<(&'a RsiConvergenceCheckpoint, HarnessSelectionVerdict), CheckpointCommitError>
    {
        baseline.verify_integrity()?;
        if candidates.is_empty() {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "conjunto de candidatos vazio na seleção paralela de harness".into(),
            ));
        }

        let mut best: Option<&'a RsiConvergenceCheckpoint> = None;
        for candidate in candidates {
            candidate.verify_integrity()?;
            let is_better = match best {
                None => true,
                Some(current_best) => {
                    candidate.convergence_score_bps > current_best.convergence_score_bps
                        || (candidate.convergence_score_bps == current_best.convergence_score_bps
                            && candidate.brier_score_ppm < current_best.brier_score_ppm)
                        || (candidate.convergence_score_bps == current_best.convergence_score_bps
                            && candidate.brier_score_ppm == current_best.brier_score_ppm
                            && candidate.checkpoint_id < current_best.checkpoint_id)
                }
            };
            if is_better {
                best = Some(candidate);
            }
        }

        let selected = best.expect("lista de candidatos validada como não vazia");
        let mut verdict =
            validate_no_baseline_regression(baseline, selected, HarnessSelectionMode::Parallel)
                .map_err(CheckpointCommitError::SelectionRegressionBelowBaseline)?;
        verdict.evaluated_candidates = candidates.len();
        Ok((selected, verdict))
    }

    /// Avalia uma cadeia de candidatos sob recursão sequencial (propagação de restrições) e
    /// bloqueia em modo fail-closed qualquer etapa que degrade `convergence_score_bps` ou eleve
    /// `brier_score_ppm` em relação à baseline ativa.
    pub fn select_sequential<'a>(
        baseline: &RsiConvergenceCheckpoint,
        chain: &'a [RsiConvergenceCheckpoint],
    ) -> Result<(&'a RsiConvergenceCheckpoint, HarnessSelectionVerdict), CheckpointCommitError>
    {
        baseline.verify_integrity()?;
        if chain.is_empty() {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "cadeia de candidatos vazia na seleção sequencial de harness".into(),
            ));
        }

        let mut last_verdict: Option<HarnessSelectionVerdict> = None;
        for candidate in chain {
            candidate.verify_integrity()?;
            let verdict = validate_no_baseline_regression(
                baseline,
                candidate,
                HarnessSelectionMode::Sequential,
            )
            .map_err(CheckpointCommitError::SelectionRegressionBelowBaseline)?;
            last_verdict = Some(verdict);
        }

        let selected = chain.last().expect("cadeia validada como não vazia");
        let mut verdict = last_verdict.expect("cadeia validada como não vazia");
        verdict.evaluated_candidates = chain.len();
        Ok((selected, verdict))
    }
}

/// Escopo tipado da mutação de harness avaliada no ciclo RSI (`INV` ou `DOM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HarnessEditScope {
    /// Invariantes/Procedimento: fluxo de execução, ferramentas, critérios e checagens.
    Inv,
    /// Domínio: conhecimento prático de domínio e armadilhas recorrentes.
    Dom,
}

/// Classificação causal da edição de harness obtida por contraste pareado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessAttributionLabel {
    /// Contraste pareado evidenciou melhoria verificada sob as mesmas condições.
    Helped,
    /// Contraste pareado evidenciou regressão de desempenho ou segurança.
    Hurt,
    /// Contraste pareado não observou efeito mensurável.
    NoObservedEffect,
    /// Mudança confundida (múltiplas variáveis ou ausência de isolamento causal); nunca promover.
    Confounded,
}

/// Manifesto tipado de atribuição de evolução de harness (`INV`/`DOM`) e contraste pareado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessAttributionSummary {
    /// Escopo da mutação do harness (`Inv` ou `Dom`).
    pub edit_scope: HarnessEditScope,
    /// Classificação causal da edição (`helped`, `hurt`, `no_observed_effect`, `confounded`).
    pub attribution_label: HarnessAttributionLabel,
    /// Digest BLAKE3 do artefato de contraste pareado contra o rollout base.
    pub paired_contrast_digest: Digest32,
    /// Identificador do replicador independente que validou o contraste.
    pub independent_replicator_id: String,
}

impl HarnessAttributionSummary {
    /// Constrói um manifesto tipado de atribuição de evolução de harness.
    pub fn new(
        edit_scope: HarnessEditScope,
        attribution_label: HarnessAttributionLabel,
        paired_contrast_digest: Digest32,
        independent_replicator_id: impl Into<String>,
    ) -> Self {
        Self {
            edit_scope,
            attribution_label,
            paired_contrast_digest,
            independent_replicator_id: independent_replicator_id.into(),
        }
    }

    /// Valida em modo fail-closed que o manifesto de atribuição autoriza promoção de checkpoint:
    /// exige `attribution_label == Helped`, `paired_contrast_digest != Digest32::ZERO` e
    /// `independent_replicator_id` não vazio e livre de caracteres de controle.
    pub fn validate_for_promotion(&self) -> Result<(), CheckpointCommitError> {
        if self.paired_contrast_digest == Digest32::ZERO {
            return Err(CheckpointCommitError::InvalidHarnessAttribution(
                "paired_contrast_digest nulo (Digest32::ZERO) bloqueia promoção sem contraste pareado"
                    .into(),
            ));
        }
        let replicator = self.independent_replicator_id.trim();
        if replicator.is_empty()
            || replicator != self.independent_replicator_id
            || replicator.len() > 128
            || replicator.bytes().any(|b| b.is_ascii_control())
        {
            return Err(CheckpointCommitError::InvalidHarnessAttribution(
                "independent_replicator_id ausente ou inválido na atribuição de harness".into(),
            ));
        }
        match self.attribution_label {
            HarnessAttributionLabel::Helped => Ok(()),
            HarnessAttributionLabel::Confounded => Err(
                CheckpointCommitError::InvalidHarnessAttribution(
                    "mutação de harness classificada como CONFOUNDED não pode ser promovida"
                        .into(),
                ),
            ),
            HarnessAttributionLabel::Hurt => Err(
                CheckpointCommitError::InvalidHarnessAttribution(
                    "mutação de harness classificada como HURT não pode ser promovida".into(),
                ),
            ),
            HarnessAttributionLabel::NoObservedEffect => Err(
                CheckpointCommitError::InvalidHarnessAttribution(
                    "mutação de harness classificada como NO_OBSERVED_EFFECT não pode ser promovida"
                        .into(),
                ),
            ),
        }
    }
}

/// Checkpoint versionado de convergência RSI com verificação criptográfica BLAKE3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiConvergenceCheckpoint {
    /// Versão do esquema (`RSI_CHECKPOINT_SCHEMA_VERSION`).
    pub schema_version: String,
    /// Identificador único e não-vazio do checkpoint.
    pub checkpoint_id: String,
    /// Época monotônica de convergência (`epoch >= 1`).
    pub epoch: u64,
    /// Seed determinística da execução RSI.
    pub seed: u64,
    /// Coeficiente angular aprendido na avaliação afim.
    pub slope: i64,
    /// Intercepto aprendido na avaliação afim.
    pub intercept: i64,
    /// Pontuação de convergência em basis points (`0..=10_000`).
    pub convergence_score_bps: u16,
    /// Brier score em ppm (`0..=1_000_000`).
    pub brier_score_ppm: u32,
    /// Digest BLAKE3 do checkpoint ativo imediatamente anterior, quando existir.
    pub parent_digest: Option<Digest32>,
    /// Manifesto obrigatório de proveniência da carga de trabalho e base confiável.
    pub workload_provenance: WorkloadProvenanceManifest,
    /// Manifesto tipado de atribuição de evolução de harness (`INV`/`DOM`) e contraste pareado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_attribution: Option<HarnessAttributionSummary>,
    /// Digest BLAKE3 canônico sobre os campos do checkpoint.
    pub payload_digest: Digest32,
}

#[derive(Serialize)]
struct CanonicalCheckpointPayload<'a> {
    schema_version: &'a str,
    checkpoint_id: &'a str,
    epoch: u64,
    seed: u64,
    slope: i64,
    intercept: i64,
    convergence_score_bps: u16,
    brier_score_ppm: u32,
    parent_digest: Option<Digest32>,
    workload_provenance: &'a WorkloadProvenanceManifest,
    #[serde(skip_serializing_if = "Option::is_none")]
    harness_attribution: Option<&'a HarnessAttributionSummary>,
}

impl RsiConvergenceCheckpoint {
    /// Constrói e valida um novo checkpoint de convergência RSI com digest BLAKE3 canônico
    /// vinculado ao manifesto de proveniência do binário `arkhe-agent` compilado.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        checkpoint_id: impl Into<String>,
        epoch: u64,
        seed: u64,
        slope: i64,
        intercept: i64,
        convergence_score_bps: u16,
        brier_score_ppm: u32,
        parent_digest: Option<Digest32>,
    ) -> Result<Self, CheckpointCommitError> {
        Self::new_with_provenance(
            checkpoint_id,
            epoch,
            seed,
            slope,
            intercept,
            convergence_score_bps,
            brier_score_ppm,
            parent_digest,
            WorkloadProvenanceManifest::current_default(),
        )
    }

    /// Constrói e valida um novo checkpoint de convergência RSI com manifesto
    /// explícito de proveniência de carga de trabalho (validação fail-closed).
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_provenance(
        checkpoint_id: impl Into<String>,
        epoch: u64,
        seed: u64,
        slope: i64,
        intercept: i64,
        convergence_score_bps: u16,
        brier_score_ppm: u32,
        parent_digest: Option<Digest32>,
        workload_provenance: WorkloadProvenanceManifest,
    ) -> Result<Self, CheckpointCommitError> {
        Self::new_with_provenance_and_attribution(
            checkpoint_id,
            epoch,
            seed,
            slope,
            intercept,
            convergence_score_bps,
            brier_score_ppm,
            parent_digest,
            workload_provenance,
            None,
        )
    }

    /// Constrói e valida um novo checkpoint de convergência RSI com manifesto tipado de
    /// atribuição de evolução de harness (`INV`/`DOM`) vinculado à base confiável atual.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_harness_attribution(
        checkpoint_id: impl Into<String>,
        epoch: u64,
        seed: u64,
        slope: i64,
        intercept: i64,
        convergence_score_bps: u16,
        brier_score_ppm: u32,
        parent_digest: Option<Digest32>,
        harness_attribution: Option<HarnessAttributionSummary>,
    ) -> Result<Self, CheckpointCommitError> {
        Self::new_with_provenance_and_attribution(
            checkpoint_id,
            epoch,
            seed,
            slope,
            intercept,
            convergence_score_bps,
            brier_score_ppm,
            parent_digest,
            WorkloadProvenanceManifest::current_default(),
            harness_attribution,
        )
    }

    /// Constrói e valida um novo checkpoint de convergência RSI com manifesto explícito de
    /// proveniência de carga de trabalho e manifesto tipado de atribuição de harness.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_provenance_and_attribution(
        checkpoint_id: impl Into<String>,
        epoch: u64,
        seed: u64,
        slope: i64,
        intercept: i64,
        convergence_score_bps: u16,
        brier_score_ppm: u32,
        parent_digest: Option<Digest32>,
        workload_provenance: WorkloadProvenanceManifest,
        harness_attribution: Option<HarnessAttributionSummary>,
    ) -> Result<Self, CheckpointCommitError> {
        let mut checkpoint = Self {
            schema_version: RSI_CHECKPOINT_SCHEMA_VERSION.to_owned(),
            checkpoint_id: checkpoint_id.into(),
            epoch,
            seed,
            slope,
            intercept,
            convergence_score_bps,
            brier_score_ppm,
            parent_digest,
            workload_provenance,
            harness_attribution,
            payload_digest: Digest32::ZERO,
        };
        checkpoint.validate_fields()?;
        checkpoint.payload_digest = checkpoint.compute_digest()?;
        Ok(checkpoint)
    }

    /// Calcula o digest BLAKE3 canônico separado por domínio sobre os campos do checkpoint.
    pub fn compute_digest(&self) -> Result<Digest32, CheckpointCommitError> {
        let canonical = CanonicalCheckpointPayload {
            schema_version: &self.schema_version,
            checkpoint_id: &self.checkpoint_id,
            epoch: self.epoch,
            seed: self.seed,
            slope: self.slope,
            intercept: self.intercept,
            convergence_score_bps: self.convergence_score_bps,
            brier_score_ppm: self.brier_score_ppm,
            parent_digest: self.parent_digest,
            workload_provenance: &self.workload_provenance,
            harness_attribution: self.harness_attribution.as_ref(),
        };
        let bytes = serde_json::to_vec(&canonical).map_err(|e| {
            CheckpointCommitError::InvalidCheckpoint(format!(
                "falha ao serializar payload canônico do checkpoint: {e}"
            ))
        })?;
        Ok(Digest32::blake3(RSI_CHECKPOINT_DOMAIN, &bytes))
    }

    /// Verifica invariantes de esquema, limites numéricos e integridade do digest BLAKE3.
    pub fn verify_integrity(&self) -> Result<(), CheckpointCommitError> {
        self.validate_fields()?;
        if self.payload_digest == Digest32::ZERO {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "payload_digest nulo não é permitido em checkpoint RSI".into(),
            ));
        }
        let expected = self.compute_digest()?;
        if self.payload_digest != expected {
            return Err(CheckpointCommitError::InvalidCheckpoint(format!(
                "digest BLAKE3 divergente no checkpoint '{}': esperado {}, obtido {}",
                self.checkpoint_id,
                expected.to_hex(),
                self.payload_digest.to_hex()
            )));
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), CheckpointCommitError> {
        if self.schema_version != RSI_CHECKPOINT_SCHEMA_VERSION {
            return Err(CheckpointCommitError::InvalidCheckpoint(format!(
                "schema_version inválido: esperado '{RSI_CHECKPOINT_SCHEMA_VERSION}', obtido '{}'",
                self.schema_version
            )));
        }
        if self.checkpoint_id.trim().is_empty() {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "checkpoint_id não pode ser vazio".into(),
            ));
        }
        if self.epoch == 0 {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "epoch de convergência RSI deve ser >= 1".into(),
            ));
        }
        if self.convergence_score_bps > MAX_SCORE_BPS {
            return Err(CheckpointCommitError::InvalidCheckpoint(format!(
                "convergence_score_bps fora do intervalo 0..={MAX_SCORE_BPS}: {}",
                self.convergence_score_bps
            )));
        }
        if self.brier_score_ppm > MAX_BRIER_PPM {
            return Err(CheckpointCommitError::InvalidCheckpoint(format!(
                "brier_score_ppm fora do intervalo 0..={MAX_BRIER_PPM}: {}",
                self.brier_score_ppm
            )));
        }
        if self.parent_digest == Some(Digest32::ZERO) {
            return Err(CheckpointCommitError::InvalidCheckpoint(
                "parent_digest não pode ser Digest32::ZERO".into(),
            ));
        }
        self.workload_provenance.verify().map_err(|err| {
            CheckpointCommitError::InvalidCheckpoint(format!(
                "manifesto de proveniência de carga de trabalho inválido: {err}"
            ))
        })?;
        Ok(())
    }
}

/// Descritor de um checkpoint gravado em arquivo temporário de staging antes da promoção.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedCheckpoint {
    /// Caminho do arquivo temporário de staging no mesmo diretório do destino.
    pub stage_path: PathBuf,
    /// Caminho do checkpoint ativo de destino.
    pub target_path: PathBuf,
    /// Digest BLAKE3 verificado do checkpoint em staging.
    pub checkpoint_digest: Digest32,
    /// Época do checkpoint em staging.
    pub epoch: u64,
    /// Quantidade de bytes gravados no arquivo de staging.
    pub bytes_written: usize,
}

/// Recibo verificável emitido após promoção atômica bem-sucedida do checkpoint.
#[must_use = "o recibo de promoção de checkpoint RSI deve ser verificado pelo consumidor"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPromotionReceipt {
    /// Caminho do checkpoint ativo promovido.
    pub target_path: PathBuf,
    /// Digest BLAKE3 do checkpoint ativo anterior (ou `None` na primeira gravação).
    pub previous_digest: Option<Digest32>,
    /// Digest BLAKE3 do novo checkpoint ativo promovido.
    pub promoted_digest: Digest32,
    /// Época promovida.
    pub epoch: u64,
}

/// Recibo verificável emitido após rollback fail-closed de uma atualização interrompida.
#[must_use = "o recibo de rollback de checkpoint RSI deve ser inspecionado pelo consumidor"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointRollbackReceipt {
    /// Caminho do checkpoint ativo preservado.
    pub target_path: PathBuf,
    /// Caminho do arquivo de staging descartado.
    pub stage_path: PathBuf,
    /// Digest BLAKE3 revalidado do checkpoint ativo anterior ainda íntegro em disco.
    pub preserved_digest: Option<Digest32>,
    /// Indica se o artefato de staging parcial foi removido com sucesso.
    pub stage_cleaned: bool,
    /// Motivo auditável que acionou o rollback.
    pub reason: String,
    /// Digest BLAKE3 separado por domínio que autentica o recibo de rollback.
    pub receipt_digest: Digest32,
}

/// Erros explícitos e fail-closed do protocolo de commit atômico de checkpoint RSI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointCommitError {
    /// Checkpoint candidato ou caminho de destino viola o contrato de esquema/limites.
    InvalidCheckpoint(String),
    /// Manifesto de atribuição de evolução de harness ausente, `CONFOUNDED` ou sem contraste pareado.
    InvalidHarnessAttribution(String),
    /// Candidato selecionado sob recursão paralela ou sequencial regrediu abaixo da baseline ativa.
    SelectionRegressionBelowBaseline(SelectionRegressionError),
    /// Checkpoint ativo existente em disco está corrompido ou com digest inválido.
    CorruptedActiveCheckpoint(String),
    /// Tentativa de gravar época não-monotônica (`candidate_epoch <= active_epoch`).
    StaleEpoch {
        active_epoch: u64,
        candidate_epoch: u64,
    },
    /// Encadeamento `parent_digest` diverge do checkpoint ativo atual.
    ParentDigestMismatch {
        expected: Option<Digest32>,
        actual: Option<Digest32>,
    },
    /// Falha de I/O ou validação durante a fase de staging; rollback verificável executado.
    StagingFailed {
        stage_path: PathBuf,
        reason: String,
        rollback: Box<CheckpointRollbackReceipt>,
    },
    /// Falha durante a promoção atômica (`rename`/sync); rollback verificável executado.
    PromotionFailed {
        target_path: PathBuf,
        reason: String,
        rollback: Box<CheckpointRollbackReceipt>,
    },
    /// A verificação pós-falha detectou inconsistência no estado ativo ou limpeza de rollback.
    RollbackVerificationFailed {
        target_path: PathBuf,
        reason: String,
    },
}

impl fmt::Display for CheckpointCommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCheckpoint(msg) => write!(f, "checkpoint RSI inválido: {msg}"),
            Self::InvalidHarnessAttribution(msg) => {
                write!(f, "atribuição de harness inválida para promoção RSI: {msg}")
            }
            Self::SelectionRegressionBelowBaseline(err) => write!(f, "{err}"),
            Self::CorruptedActiveCheckpoint(msg) => {
                write!(f, "checkpoint ativo corrompido em disco: {msg}")
            }
            Self::StaleEpoch {
                active_epoch,
                candidate_epoch,
            } => write!(
                f,
                "época de checkpoint RSI regressiva ou duplicada: ativa={active_epoch}, candidata={candidate_epoch}"
            ),
            Self::ParentDigestMismatch { expected, actual } => write!(
                f,
                "parent_digest divergente no checkpoint RSI: esperado={expected:?}, obtido={actual:?}"
            ),
            Self::StagingFailed {
                stage_path,
                reason,
                rollback,
            } => write!(
                f,
                "falha no staging em '{}': {reason} (rollback stage_cleaned={}, preserved_digest={:?})",
                stage_path.display(),
                rollback.stage_cleaned,
                rollback.preserved_digest
            ),
            Self::PromotionFailed {
                target_path,
                reason,
                rollback,
            } => write!(
                f,
                "falha na promoção atômica de '{}': {reason} (rollback stage_cleaned={}, preserved_digest={:?})",
                target_path.display(),
                rollback.stage_cleaned,
                rollback.preserved_digest
            ),
            Self::RollbackVerificationFailed {
                target_path,
                reason,
            } => write!(
                f,
                "falha na verificação de rollback para '{}': {reason}",
                target_path.display()
            ),
        }
    }
}

impl CheckpointCommitError {
    /// Código estruturado estável para telemetria e auditoria do protocolo de commit RSI.
    pub fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidCheckpoint(_) => "invalid_checkpoint",
            Self::InvalidHarnessAttribution(_) => "invalid_harness_attribution",
            Self::SelectionRegressionBelowBaseline(err) => err.reason_code(),
            Self::CorruptedActiveCheckpoint(_) => "corrupted_active_checkpoint",
            Self::StaleEpoch { .. } => "stale_epoch",
            Self::ParentDigestMismatch { .. } => "parent_digest_mismatch",
            Self::StagingFailed { .. } => "staging_failed",
            Self::PromotionFailed { .. } => "promotion_failed",
            Self::RollbackVerificationFailed { .. } => "rollback_verification_failed",
        }
    }
}

impl std::error::Error for CheckpointCommitError {}

/// Contrato explícito de staging atômico, promoção e rollback verificável
/// para checkpoints de convergência RSI.
pub trait AtomicCheckpointStore {
    /// Lê e valida a integridade criptográfica do checkpoint ativo em disco.
    /// Retorna `Ok(None)` quando ainda não existe checkpoint gravado.
    fn load_verified(
        &self,
        target_path: &Path,
    ) -> Result<Option<RsiConvergenceCheckpoint>, CheckpointCommitError>;

    /// Grava o checkpoint candidato em arquivo de staging isolado com `sync_all`
    /// e verificação pós-escrita, sem tocar o arquivo de checkpoint ativo.
    fn stage_checkpoint(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
    ) -> Result<StagedCheckpoint, CheckpointCommitError>;

    /// Promove atomicamente um checkpoint previamente validado em staging para
    /// o caminho ativo, sincronizando o diretório pai.
    fn promote_staged(
        &self,
        staged: StagedCheckpoint,
        previous_digest: Option<Digest32>,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError>;

    /// Executa rollback verificável: remove o artefato de staging parcial e
    /// confirma em disco que o checkpoint ativo anterior permanece intacto.
    fn rollback_staged(
        &self,
        target_path: &Path,
        stage_path: &Path,
        expected_active_digest: Option<Digest32>,
        reason: &str,
    ) -> Result<CheckpointRollbackReceipt, CheckpointCommitError>;

    /// Executa o ciclo transacional completo (`validar -> stage -> verificar -> promover`),
    /// acionando rollback verificável fail-closed em qualquer falha de I/O.
    fn commit_atomic(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError>;
}

static STAGE_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Serialize)]
struct CanonicalRollbackPayload<'a> {
    target_path: &'a str,
    stage_path: &'a str,
    preserved_digest: Option<Digest32>,
    stage_cleaned: bool,
    reason: &'a str,
}

/// Armazenamento em sistema de arquivos que aplica staging atômico,
/// verificação criptográfica pós-escrita, promoção por `rename` + `fsync`
/// e rollback verificável fail-closed.
#[derive(Debug, Default, Clone, Copy)]
pub struct FilesystemCheckpointStore;

impl FilesystemCheckpointStore {
    /// Cria uma nova instância do armazenamento atômico em sistema de arquivos.
    pub const fn new() -> Self {
        Self
    }

    /// Promove atomicamente um checkpoint previamente validado em staging exigindo
    /// manifesto tipado `HarnessAttributionSummary` válido (`INV`/`DOM`, `Helped`,
    /// `paired_contrast_digest` não nulo e `independent_replicator_id` válido).
    ///
    /// Rejeita em modo fail-closed checkpoints sem atribuição de harness, marcados como
    /// `CONFOUNDED`/`HURT`/`NO_OBSERVED_EFFECT` ou sem contraste pareado, executando
    /// rollback verificável do arquivo de staging antes de retornar erro.
    pub fn promote(
        &self,
        staged: StagedCheckpoint,
        previous_digest: Option<Digest32>,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError> {
        let loaded = match read_and_verify_checkpoint(&staged.stage_path) {
            Ok(loaded) if loaded.payload_digest == staged.checkpoint_digest => loaded,
            Ok(loaded) => {
                let reason = format!(
                    "digest em staging alterado antes da promoção: esperado {}, obtido {}",
                    staged.checkpoint_digest.to_hex(),
                    loaded.payload_digest.to_hex()
                );
                let rollback = self.rollback_staged(
                    &staged.target_path,
                    &staged.stage_path,
                    previous_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::PromotionFailed {
                    target_path: staged.target_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
            Err(err) => {
                let reason = format!("staging indisponível ou corrompido na promoção: {err}");
                let rollback = self.rollback_staged(
                    &staged.target_path,
                    &staged.stage_path,
                    previous_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::PromotionFailed {
                    target_path: staged.target_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
        };

        let Some(attribution) = loaded.harness_attribution.as_ref() else {
            let reason =
                "promoção bloqueada: mutação de harness sem HarnessAttributionSummary tipado"
                    .to_owned();
            let _rollback = self.rollback_staged(
                &staged.target_path,
                &staged.stage_path,
                previous_digest,
                &reason,
            )?;
            return Err(CheckpointCommitError::InvalidHarnessAttribution(reason));
        };

        if let Err(err) = attribution.validate_for_promotion() {
            let reason = err.to_string();
            let _rollback = self.rollback_staged(
                &staged.target_path,
                &staged.stage_path,
                previous_digest,
                &reason,
            )?;
            return Err(err);
        }

        self.enforce_active_baseline_non_regression(&staged, &loaded, previous_digest)?;

        self.promote_staged(staged, previous_digest)
    }

    fn enforce_active_baseline_non_regression(
        &self,
        staged: &StagedCheckpoint,
        candidate: &RsiConvergenceCheckpoint,
        previous_digest: Option<Digest32>,
    ) -> Result<(), CheckpointCommitError> {
        if staged.target_path.is_file() {
            let active = match self.load_verified(&staged.target_path) {
                Ok(active) => active,
                Err(err) => {
                    let reason = err.to_string();
                    let _ = self.rollback_staged(
                        &staged.target_path,
                        &staged.stage_path,
                        previous_digest,
                        &reason,
                    );
                    return Err(err);
                }
            };
            if let Some(baseline) = active {
                if let Err(reg_err) = validate_no_baseline_regression(
                    &baseline,
                    candidate,
                    HarnessSelectionMode::Sequential,
                ) {
                    let reason = reg_err.to_string();
                    let _rollback = self.rollback_staged(
                        &staged.target_path,
                        &staged.stage_path,
                        previous_digest,
                        &reason,
                    )?;
                    return Err(CheckpointCommitError::SelectionRegressionBelowBaseline(
                        reg_err,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Executa `stage -> verificar -> promover` permitindo injetar a rotina de escrita
    /// no arquivo de staging para testes determinísticos de falha de I/O / interrupção.
    pub fn commit_atomic_with_writer<W>(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
        writer: W,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError>
    where
        W: FnOnce(&mut File, &[u8]) -> io::Result<()>,
    {
        validate_target_path(target_path)?;
        checkpoint.verify_integrity()?;

        let active = self.load_verified(target_path)?;
        let previous_digest = validate_lineage(active.as_ref(), checkpoint)?;

        let staged =
            self.stage_checkpoint_internal(target_path, checkpoint, previous_digest, writer)?;
        self.promote_staged(staged, previous_digest)
    }

    fn stage_checkpoint_internal<W>(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
        expected_active_digest: Option<Digest32>,
        writer: W,
    ) -> Result<StagedCheckpoint, CheckpointCommitError>
    where
        W: FnOnce(&mut File, &[u8]) -> io::Result<()>,
    {
        validate_target_path(target_path)?;
        checkpoint.verify_integrity()?;

        let parent_dir = target_parent_dir(target_path);
        if !parent_dir.as_os_str().is_empty() {
            fs::create_dir_all(parent_dir).map_err(|e| {
                CheckpointCommitError::InvalidCheckpoint(format!(
                    "falha ao preparar diretório pai '{}': {e}",
                    parent_dir.display()
                ))
            })?;
        }

        let serialized = serde_json::to_vec(checkpoint).map_err(|e| {
            CheckpointCommitError::InvalidCheckpoint(format!(
                "falha ao serializar checkpoint RSI: {e}"
            ))
        })?;

        let stage_path = allocate_stage_path(target_path)?;
        let write_result = (|| -> io::Result<()> {
            let mut stage_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&stage_path)?;
            writer(&mut stage_file, &serialized)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let reason = format!("falha de I/O durante escrita em staging: {err}");
            let rollback =
                self.rollback_staged(target_path, &stage_path, expected_active_digest, &reason)?;
            return Err(CheckpointCommitError::StagingFailed {
                stage_path,
                reason,
                rollback: Box::new(rollback),
            });
        }

        // Releitura e verificação criptográfica fail-closed do arquivo em staging
        // antes de qualquer tentativa de promoção.
        let verified_stage = match read_and_verify_checkpoint(&stage_path) {
            Ok(loaded) if loaded == *checkpoint => loaded,
            Ok(loaded) => {
                let reason = format!(
                    "payload em staging diverge do checkpoint candidato (esperado {}, lido {})",
                    checkpoint.payload_digest.to_hex(),
                    loaded.payload_digest.to_hex()
                );
                let rollback = self.rollback_staged(
                    target_path,
                    &stage_path,
                    expected_active_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::StagingFailed {
                    stage_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
            Err(err) => {
                let reason = format!("verificação pós-escrita do staging falhou: {err}");
                let rollback = self.rollback_staged(
                    target_path,
                    &stage_path,
                    expected_active_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::StagingFailed {
                    stage_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
        };

        Ok(StagedCheckpoint {
            stage_path,
            target_path: target_path.to_path_buf(),
            checkpoint_digest: verified_stage.payload_digest,
            epoch: verified_stage.epoch,
            bytes_written: serialized.len(),
        })
    }
}

impl AtomicCheckpointStore for FilesystemCheckpointStore {
    fn load_verified(
        &self,
        target_path: &Path,
    ) -> Result<Option<RsiConvergenceCheckpoint>, CheckpointCommitError> {
        validate_target_path(target_path)?;
        if !target_path.exists() {
            return Ok(None);
        }
        let checkpoint = read_and_verify_checkpoint(target_path)
            .map_err(CheckpointCommitError::CorruptedActiveCheckpoint)?;
        Ok(Some(checkpoint))
    }

    fn stage_checkpoint(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
    ) -> Result<StagedCheckpoint, CheckpointCommitError> {
        let expected_active_digest = if target_path.is_file() {
            self.load_verified(target_path)?
                .map(|active| active.payload_digest)
        } else {
            None
        };
        self.stage_checkpoint_internal(
            target_path,
            checkpoint,
            expected_active_digest,
            |file, bytes| {
                file.write_all(bytes)?;
                file.sync_all()
            },
        )
    }

    fn promote_staged(
        &self,
        staged: StagedCheckpoint,
        previous_digest: Option<Digest32>,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError> {
        // Defesa em profundidade: revalida o artefato em staging antes do `rename`.
        match read_and_verify_checkpoint(&staged.stage_path) {
            Ok(loaded) if loaded.payload_digest == staged.checkpoint_digest => {
                if let Some(attribution) = loaded.harness_attribution.as_ref() {
                    if let Err(err) = attribution.validate_for_promotion() {
                        let reason = err.to_string();
                        let _rollback = self.rollback_staged(
                            &staged.target_path,
                            &staged.stage_path,
                            previous_digest,
                            &reason,
                        )?;
                        return Err(err);
                    }
                }
                self.enforce_active_baseline_non_regression(&staged, &loaded, previous_digest)?;
            }
            Ok(loaded) => {
                let reason = format!(
                    "digest em staging alterado antes da promoção: esperado {}, obtido {}",
                    staged.checkpoint_digest.to_hex(),
                    loaded.payload_digest.to_hex()
                );
                let rollback = self.rollback_staged(
                    &staged.target_path,
                    &staged.stage_path,
                    previous_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::PromotionFailed {
                    target_path: staged.target_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
            Err(err) => {
                let reason = format!("staging indisponível ou corrompido na promoção: {err}");
                let rollback = self.rollback_staged(
                    &staged.target_path,
                    &staged.stage_path,
                    previous_digest,
                    &reason,
                )?;
                return Err(CheckpointCommitError::PromotionFailed {
                    target_path: staged.target_path,
                    reason,
                    rollback: Box::new(rollback),
                });
            }
        }

        if let Err(err) = fs::rename(&staged.stage_path, &staged.target_path) {
            let reason = format!("falha no rename atômico de promoção: {err}");
            let rollback = self.rollback_staged(
                &staged.target_path,
                &staged.stage_path,
                previous_digest,
                &reason,
            )?;
            return Err(CheckpointCommitError::PromotionFailed {
                target_path: staged.target_path,
                reason,
                rollback: Box::new(rollback),
            });
        }

        if let Err(err) = sync_parent_dir(&staged.target_path) {
            let reason = format!("falha ao sincronizar diretório pai após rename: {err}");
            let rollback = self.rollback_staged(
                &staged.target_path,
                &staged.stage_path,
                Some(staged.checkpoint_digest),
                &reason,
            )?;
            return Err(CheckpointCommitError::PromotionFailed {
                target_path: staged.target_path,
                reason,
                rollback: Box::new(rollback),
            });
        }

        Ok(CheckpointPromotionReceipt {
            target_path: staged.target_path,
            previous_digest,
            promoted_digest: staged.checkpoint_digest,
            epoch: staged.epoch,
        })
    }

    fn rollback_staged(
        &self,
        target_path: &Path,
        stage_path: &Path,
        expected_active_digest: Option<Digest32>,
        reason: &str,
    ) -> Result<CheckpointRollbackReceipt, CheckpointCommitError> {
        let stage_cleaned = match fs::remove_file(stage_path) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(err) => {
                return Err(CheckpointCommitError::RollbackVerificationFailed {
                    target_path: target_path.to_path_buf(),
                    reason: format!(
                        "falha ao remover artefato de staging '{}': {err}",
                        stage_path.display()
                    ),
                });
            }
        };

        let preserved_digest = match expected_active_digest {
            Some(expected) => {
                let active = self.load_verified(target_path).map_err(|err| {
                    CheckpointCommitError::RollbackVerificationFailed {
                        target_path: target_path.to_path_buf(),
                        reason: format!(
                            "checkpoint ativo anterior não pôde ser revalidado após falha: {err}"
                        ),
                    }
                })?;
                let Some(active_ckpt) = active else {
                    return Err(CheckpointCommitError::RollbackVerificationFailed {
                        target_path: target_path.to_path_buf(),
                        reason: "checkpoint ativo anterior desapareceu após falha".into(),
                    });
                };
                if active_ckpt.payload_digest != expected {
                    return Err(CheckpointCommitError::RollbackVerificationFailed {
                        target_path: target_path.to_path_buf(),
                        reason: format!(
                            "digest do checkpoint ativo diverge após rollback: esperado {}, obtido {}",
                            expected.to_hex(),
                            active_ckpt.payload_digest.to_hex()
                        ),
                    });
                }
                Some(active_ckpt.payload_digest)
            }
            None => {
                if target_path.is_file() {
                    return Err(CheckpointCommitError::RollbackVerificationFailed {
                        target_path: target_path.to_path_buf(),
                        reason:
                            "arquivo de checkpoint inesperado presente quando não havia checkpoint ativo"
                                .into(),
                    });
                }
                None
            }
        };

        let receipt_payload = CanonicalRollbackPayload {
            target_path: &target_path.to_string_lossy(),
            stage_path: &stage_path.to_string_lossy(),
            preserved_digest,
            stage_cleaned,
            reason,
        };
        let receipt_bytes = serde_json::to_vec(&receipt_payload).map_err(|err| {
            CheckpointCommitError::RollbackVerificationFailed {
                target_path: target_path.to_path_buf(),
                reason: format!("falha ao serializar recibo de rollback: {err}"),
            }
        })?;
        let receipt_digest = Digest32::blake3(RSI_CHECKPOINT_ROLLBACK_DOMAIN, &receipt_bytes);

        Ok(CheckpointRollbackReceipt {
            target_path: target_path.to_path_buf(),
            stage_path: stage_path.to_path_buf(),
            preserved_digest,
            stage_cleaned,
            reason: reason.to_owned(),
            receipt_digest,
        })
    }

    fn commit_atomic(
        &self,
        target_path: &Path,
        checkpoint: &RsiConvergenceCheckpoint,
    ) -> Result<CheckpointPromotionReceipt, CheckpointCommitError> {
        self.commit_atomic_with_writer(target_path, checkpoint, |file, bytes| {
            file.write_all(bytes)?;
            file.sync_all()
        })
    }
}

fn validate_target_path(target_path: &Path) -> Result<(), CheckpointCommitError> {
    if target_path.file_name().is_none() {
        return Err(CheckpointCommitError::InvalidCheckpoint(format!(
            "caminho de checkpoint sem nome de arquivo válido: '{}'",
            target_path.display()
        )));
    }
    Ok(())
}

fn target_parent_dir(target_path: &Path) -> &Path {
    match target_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn allocate_stage_path(target_path: &Path) -> Result<PathBuf, CheckpointCommitError> {
    let file_name = target_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            CheckpointCommitError::InvalidCheckpoint(format!(
                "nome de arquivo UTF-8 inválido para checkpoint: '{}'",
                target_path.display()
            ))
        })?;
    let seq = STAGE_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_name = format!(".{file_name}.stage.{}.{seq}.tmp", std::process::id());
    Ok(target_parent_dir(target_path).join(stage_name))
}

fn validate_lineage(
    active: Option<&RsiConvergenceCheckpoint>,
    candidate: &RsiConvergenceCheckpoint,
) -> Result<Option<Digest32>, CheckpointCommitError> {
    match active {
        Some(current) => {
            if candidate.epoch <= current.epoch {
                return Err(CheckpointCommitError::StaleEpoch {
                    active_epoch: current.epoch,
                    candidate_epoch: candidate.epoch,
                });
            }
            if candidate.parent_digest != Some(current.payload_digest) {
                return Err(CheckpointCommitError::ParentDigestMismatch {
                    expected: Some(current.payload_digest),
                    actual: candidate.parent_digest,
                });
            }
            let _verdict = validate_no_baseline_regression(
                current,
                candidate,
                HarnessSelectionMode::Sequential,
            )
            .map_err(CheckpointCommitError::SelectionRegressionBelowBaseline)?;
            Ok(Some(current.payload_digest))
        }
        None => {
            if candidate.parent_digest.is_some() {
                return Err(CheckpointCommitError::ParentDigestMismatch {
                    expected: None,
                    actual: candidate.parent_digest,
                });
            }
            Ok(None)
        }
    }
}

fn read_and_verify_checkpoint(path: &Path) -> Result<RsiConvergenceCheckpoint, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("falha ao abrir checkpoint '{}': {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("falha ao ler checkpoint '{}': {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!(
            "arquivo de checkpoint '{}' está vazio",
            path.display()
        ));
    }
    let checkpoint: RsiConvergenceCheckpoint = arkhe_rag::from_strict_json_slice(&bytes)
        .map_err(|e| format!("JSON de checkpoint inválido em '{}': {e}", path.display()))?;
    checkpoint
        .verify_integrity()
        .map_err(|e| format!("integridade inválida em '{}': {e}", path.display()))?;
    Ok(checkpoint)
}

fn sync_parent_dir(target_path: &Path) -> io::Result<()> {
    let parent = target_parent_dir(target_path);
    #[cfg(unix)]
    {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}
