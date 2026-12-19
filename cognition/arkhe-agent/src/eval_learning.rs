//! Aprendiz afim de referência e contrato de commit atômico de checkpoints de
//! convergência RSI utilizados pelo adaptador de avaliação em `arkhe-agent`.

use arkhe_cognition_sdk::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::path::{Path, PathBuf};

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
}

impl RsiConvergenceCheckpoint {
    /// Constrói e valida um novo checkpoint de convergência RSI com digest BLAKE3 canônico.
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
