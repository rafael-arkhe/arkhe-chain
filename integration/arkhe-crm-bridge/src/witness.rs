//! Contrato de testemunha externa contra rollback completo do banco SQLite.

use crate::v2::Checkpoint;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

/// Código canônico de erro retornado em modo fail-closed quando o banco SQLite
/// retrocede ou diverge em relação ao último checkpoint testemunhado.
pub const ERR_ROLLBACK_DETECTED: &str = "ERR_ROLLBACK_DETECTED";

/// Par monotônico `(epoch, root_hash)` observado e registrado por uma testemunha externa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessCheckpoint {
    /// Época monotônica correspondente ao `leaf_count` do checkpoint v2.
    pub epoch: u64,
    /// Raiz MMR canônica em hexadecimal minúsculo (32 bytes / 64 caracteres).
    pub root_hash: String,
}

impl WitnessCheckpoint {
    /// Constrói um [`WitnessCheckpoint`] a partir de um [`Checkpoint`] v2.
    pub fn from_checkpoint(checkpoint: &Checkpoint) -> Self {
        Self {
            epoch: checkpoint.leaf_count,
            root_hash: checkpoint.root.clone(),
        }
    }
}

/// Erro fail-closed emitido quando o estado local do SQLite viola a monotonicidade
/// `(epoch, root_hash)` em relação ao último checkpoint testemunhado externamente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackDetected {
    /// Código estável de erro (`ERR_ROLLBACK_DETECTED`).
    pub code: &'static str,
    /// Época registrada pela testemunha externa.
    pub witnessed_epoch: u64,
    /// Raiz MMR registrada pela testemunha externa.
    pub witnessed_root_hash: String,
    /// Época observada no banco SQLite local (`0` quando vazio).
    pub local_epoch: u64,
    /// Raiz MMR observada no banco SQLite local (`None` quando vazio).
    pub local_root_hash: Option<String>,
    /// Descrição diagnóstica da violação detectada.
    pub reason: String,
}

impl RollbackDetected {
    /// Cria erro de regressão de época (snapshot antigo ou banco zerado).
    pub fn epoch_regression(
        witnessed: &WitnessCheckpoint,
        local: Option<&WitnessCheckpoint>,
    ) -> Self {
        let (local_epoch, local_root_hash) = match local {
            Some(cp) => (cp.epoch, Some(cp.root_hash.clone())),
            None => (0, None),
        };
        Self {
            code: ERR_ROLLBACK_DETECTED,
            witnessed_epoch: witnessed.epoch,
            witnessed_root_hash: witnessed.root_hash.clone(),
            local_epoch,
            local_root_hash,
            reason: format!(
                "SQLite local na época {} retrocedeu em relação à época testemunhada {}",
                local_epoch, witnessed.epoch
            ),
        }
    }

    /// Cria erro de divergência de raiz na mesma época (fork ou adulteração).
    pub fn root_divergence(witnessed: &WitnessCheckpoint, local: &WitnessCheckpoint) -> Self {
        Self {
            code: ERR_ROLLBACK_DETECTED,
            witnessed_epoch: witnessed.epoch,
            witnessed_root_hash: witnessed.root_hash.clone(),
            local_epoch: local.epoch,
            local_root_hash: Some(local.root_hash.clone()),
            reason: format!(
                "raiz MMR divergente na época {}: local={} testemunha={}",
                local.epoch, local.root_hash, witnessed.root_hash
            ),
        }
    }
}

impl fmt::Display for RollbackDetected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (witnessed_epoch={}, local_epoch={})",
            self.code, self.reason, self.witnessed_epoch, self.local_epoch
        )
    }
}

impl std::error::Error for RollbackDetected {}

/// Valida monotonicidade `(epoch, root_hash)` entre o último checkpoint testemunhado
/// e o estado atual observado no banco SQLite local.
///
/// Falha fechado com [`RollbackDetected`] (`ERR_ROLLBACK_DETECTED`) se:
/// - a testemunha conhece um checkpoint e o SQLite local está vazio;
/// - `local.epoch < witnessed.epoch` (restauração de snapshot antigo);
/// - `local.epoch == witnessed.epoch` e `local.root_hash != witnessed.root_hash` (fork/divergência).
pub fn validate_monotonicity(
    witnessed: Option<&WitnessCheckpoint>,
    local: Option<&WitnessCheckpoint>,
) -> std::result::Result<(), RollbackDetected> {
    let Some(witnessed) = witnessed else {
        return Ok(());
    };
    let Some(local) = local else {
        return Err(RollbackDetected::epoch_regression(witnessed, None));
    };
    if local.epoch < witnessed.epoch {
        return Err(RollbackDetected::epoch_regression(witnessed, Some(local)));
    }
    if local.epoch == witnessed.epoch && local.root_hash != witnessed.root_hash {
        return Err(RollbackDetected::root_divergence(witnessed, local));
    }
    Ok(())
}

/// Interface de testemunha externa para detecção fail-closed de rollback do SQLite.
///
/// Implementações devem residir em meio de persistência independente do arquivo
/// SQLite do Bridge (por exemplo, serviço remoto, log append-only ou volume separado)
/// e garantir que `(epoch, root_hash)` avance exclusivamente de forma monotônica.
pub trait ExternalCheckpointWitness: Send + Sync {
    /// Consulta o último checkpoint `(epoch, root_hash)` conhecido pela testemunha externa.
    fn latest_checkpoint(&self) -> Result<Option<WitnessCheckpoint>>;

    /// Registra um novo checkpoint `(epoch, root_hash)` na testemunha externa,
    /// rejeitando qualquer regressão de época ou divergência de raiz.
    fn record_checkpoint(&self, checkpoint: &WitnessCheckpoint) -> Result<()>;

    /// Verifica monotonicidade do estado local contra o último checkpoint testemunhado,
    /// falhando fechado com [`RollbackDetected`] em caso de rollback ou divergência.
    fn verify_monotonicity(&self, local: Option<&WitnessCheckpoint>) -> Result<()> {
        let witnessed = self
            .latest_checkpoint()
            .context("falha ao consultar testemunha externa de checkpoint")?;
        validate_monotonicity(witnessed.as_ref(), local).map_err(anyhow::Error::from)
    }
}

/// Adaptador em memória de [`ExternalCheckpointWitness`] para testes e uso em processo.
#[derive(Debug, Default)]
pub struct InMemoryCheckpointWitness {
    latest: Mutex<Option<WitnessCheckpoint>>,
}

impl InMemoryCheckpointWitness {
    /// Cria uma testemunha vazia sem checkpoints registrados.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cria uma testemunha inicializada com um checkpoint pré-existente.
    pub fn with_checkpoint(checkpoint: WitnessCheckpoint) -> Self {
        Self {
            latest: Mutex::new(Some(checkpoint)),
        }
    }
}

impl ExternalCheckpointWitness for InMemoryCheckpointWitness {
    fn latest_checkpoint(&self) -> Result<Option<WitnessCheckpoint>> {
        let guard = self
            .latest
            .lock()
            .map_err(|_| anyhow!("lock da testemunha em memória corrompido"))?;
        Ok(guard.clone())
    }

    fn record_checkpoint(&self, checkpoint: &WitnessCheckpoint) -> Result<()> {
        let mut guard = self
            .latest
            .lock()
            .map_err(|_| anyhow!("lock da testemunha em memória corrompido"))?;
        validate_monotonicity(guard.as_ref(), Some(checkpoint))?;
        *guard = Some(checkpoint.clone());
        Ok(())
    }
}

/// Adaptador baseado em arquivo independente do SQLite com escrita atômica (`fsync` + rename).
#[derive(Debug)]
pub struct FileCheckpointWitness {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileCheckpointWitness {
    /// Cria uma testemunha persistida no caminho informado (fora do banco SQLite).
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        }
    }

    fn read_unlocked(&self) -> Result<Option<WitnessCheckpoint>> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let checkpoint: WitnessCheckpoint = serde_json::from_slice(&bytes)
                    .context("arquivo de testemunha externa inválido")?;
                Ok(Some(checkpoint))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err).context("falha ao ler arquivo de testemunha externa"),
        }
    }
}

impl ExternalCheckpointWitness for FileCheckpointWitness {
    fn latest_checkpoint(&self) -> Result<Option<WitnessCheckpoint>> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow!("lock da testemunha em arquivo corrompido"))?;
        self.read_unlocked()
    }

    fn record_checkpoint(&self, checkpoint: &WitnessCheckpoint) -> Result<()> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| anyhow!("lock da testemunha em arquivo corrompido"))?;
        let current = self.read_unlocked()?;
        validate_monotonicity(current.as_ref(), Some(checkpoint))?;

        let tmp_path = self.path.with_extension("tmp");
        let payload = serde_json::to_vec_pretty(checkpoint)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .context("falha ao criar arquivo temporário da testemunha externa")?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &self.path)
            .context("falha ao promover arquivo da testemunha externa")?;
        Ok(())
    }
}
