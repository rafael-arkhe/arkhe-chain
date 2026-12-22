//! Interface `JournalSink` para separar a escrita síncrona em memória compartilhada
//! persistente (`/dev/shm` ou backend DAX) no hot path de 1 kHz (`AAE-6`) do
//! checkpointing assíncrono em lote para o journal em disco (`AAE-2`, `AAE-3`).
//!
//! Mantém `#![deny(unsafe_code)]` e garante semântica fail-closed quando o backlog
//! de replicação excede o limite configurado ou quando o worker de checkpoint falha.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

/// Variável de ambiente opcional para configurar um diretório SHM/tmpfs ou DAX dedicado.
pub const JOURNAL_SHM_DIR_ENV: &str = "ARKHE_JOURNAL_SHM_DIR";

/// Limite padrão de entradas pendentes na fila de replicação assíncrona para o disco
/// antes de falhar fechado (`16_384` entradas ≈ `2,5 MiB` em buffer).
pub const DEFAULT_CHECKPOINT_QUEUE_MAX_ENTRIES: usize = 16_384;

/// Mensagem determinística de erro quando o backlog de checkpoint excede o limite configurado.
pub const CHECKPOINT_QUEUE_OVERFLOW_ERROR: &str =
    "fila de replicação do checkpoint em disco excedeu o limite configurado";

/// Configuração do destino RT em memória compartilhada com checkpointing assíncrono em disco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSinkConfig {
    /// Diretório explícito de memória compartilhada (`/dev/shm` ou ponto de montagem DAX).
    /// Quando `None`, consulta `ARKHE_JOURNAL_SHM_DIR`, depois `/dev/shm` (Unix) e, por fim,
    /// recorre ao diretório do journal em disco.
    pub shm_dir: Option<PathBuf>,
    /// Limite máximo de entradas pendentes na fila de replicação para o disco (fail-closed).
    pub max_pending_entries: usize,
}

impl Default for JournalSinkConfig {
    fn default() -> Self {
        let shm_dir = std::env::var(JOURNAL_SHM_DIR_ENV)
            .ok()
            .map(|raw| raw.trim().to_owned())
            .filter(|raw| !raw.is_empty())
            .map(PathBuf::from);
        Self {
            shm_dir,
            max_pending_entries: DEFAULT_CHECKPOINT_QUEUE_MAX_ENTRIES,
        }
    }
}

impl JournalSinkConfig {
    /// Cria uma configuração com limite explícito de entradas pendentes na fila de checkpoint.
    pub fn with_max_pending_entries(mut self, max_pending_entries: usize) -> Self {
        self.max_pending_entries = max_pending_entries.max(1);
        self
    }

    /// Define explicitamente o diretório SHM/tmpfs ou DAX de destino no hot path.
    pub fn with_shm_dir(mut self, shm_dir: impl Into<PathBuf>) -> Self {
        self.shm_dir = Some(shm_dir.into());
        self
    }
}

/// Telemetria atômica de sincronização e checkpoint do [`JournalSink`].
#[derive(Default, Debug)]
pub struct JournalSinkTelemetry {
    /// Total de escritas síncronas concluídas no armazenamento RT (SHM/tmpfs ou DAX).
    pub rt_shm_writes: AtomicU64,
    /// Total de barreiras `sync_all` executadas na criação inicial do arquivo em disco.
    pub creation_sync_all_barriers: AtomicU64,
    /// Total de sincronizações do diretório pai na criação inicial em Unix.
    pub parent_dir_syncs: AtomicU64,
    /// Total de barreiras `sync_all` executadas em expansões de capacidade em disco.
    pub expansion_sync_all_barriers: AtomicU64,
    /// Total de chamadas `fdatasync`/`sync_data` forçadas por `flush_disk_checkpoint` ou `Drop`.
    pub forced_sync_data_calls: AtomicU64,
    /// Total de chamadas `fdatasync`/`sync_data` executadas pela thread de checkpoint em disco.
    pub steady_state_sync_data_calls: AtomicU64,
}

/// Contrato de persistência em dois estágios do journal de nonces (`MmapNonceJournal`):
///
/// 1. **Estágio RT (hot path 1 kHz):** escrita síncrona em memória compartilhada persistente
///    (`/dev/shm` ou backend DAX) sem `fdatasync` em disco comum.
/// 2. **Estágio de Checkpoint (background):** replicação em lote para o journal em disco via
///    thread dedicada com `fdatasync` agrupado, falhando fechado se o backlog exceder o limite
///    configurado ou se ocorrer erro de E/S em disco.
pub trait JournalSink: Send + Sync {
    /// Grava sincronamente um lote contíguo de entradas já codificadas (com `CRC32C`) a partir
    /// de `start_sequence` no backend RT (SHM/DAX) e enfileira a replicação em lote para o disco.
    ///
    /// Deve falhar fechado (`Err`) se o backlog de replicação exceder o limite configurado ou se
    /// a thread de checkpoint em disco houver encontrado falha fatal.
    fn write_rt_batch(
        &self,
        start_sequence: u64,
        encoded_batch: &[u8],
        entry_count: usize,
        requires_sync: bool,
    ) -> Result<(), String>;

    /// Expande a capacidade pré-alocada (em disco com barreiras `sync_all` e em SHM) para
    /// `new_capacity_entries`, gravando o novo cabeçalho validado por `CRC32C`.
    fn expand_capacity(
        &self,
        new_capacity_entries: u64,
        encoded_header: &[u8],
    ) -> Result<(), String>;

    /// Aguarda o checkpoint em disco drenar e sincronizar (`fdatasync`) todos os lotes pendentes
    /// enfileirados até o momento da chamada.
    fn flush_disk_checkpoint(&self) -> Result<(), String>;

    /// Verifica a saúde do sink (SHM + thread de checkpoint em disco), falhando fechado em caso
    /// de erro de E/S ou saturação da fila de replicação.
    fn health_check(&self) -> Result<(), String>;

    /// Retorna o número atual de entradas pendentes na fila de replicação para o disco.
    fn pending_checkpoint_entries(&self) -> usize;

    /// Interrompe o sink em modo abort sem aguardar drenagem de checkpoint pendente.
    fn abort(&self);
}

/// Deriva deterministicamente o caminho do arquivo SHM/DAX correspondente a `disk_path`.
///
/// Em Unix, prioriza `shm_dir_override`, depois `/dev/shm` quando disponível; caso contrário,
/// utiliza `<disk_path>.rt-shm` no mesmo diretório.
pub fn shm_journal_path_for_disk(disk_path: &Path, shm_dir_override: Option<&Path>) -> PathBuf {
    let hash = blake3::hash(disk_path.to_string_lossy().as_bytes()).to_hex();
    let file_name = format!("arkhe-rt-journal-{}.shm", &hash[..32]);

    if let Some(dir) = shm_dir_override {
        return dir.join(file_name);
    }

    #[cfg(unix)]
    {
        let dev_shm = Path::new("/dev/shm");
        if dev_shm.is_dir() {
            return dev_shm.join(file_name);
        }
    }

    PathBuf::from(format!("{}.rt-shm", disk_path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct BoundedContractSink {
        max_pending: usize,
        pending: AtomicUsize,
        healthy: AtomicBool,
    }

    impl BoundedContractSink {
        fn new(max_pending: usize) -> Self {
            Self {
                max_pending,
                pending: AtomicUsize::new(0),
                healthy: AtomicBool::new(true),
            }
        }
    }

    impl JournalSink for BoundedContractSink {
        fn write_rt_batch(
            &self,
            _start_sequence: u64,
            _encoded_batch: &[u8],
            entry_count: usize,
            _requires_sync: bool,
        ) -> Result<(), String> {
            if !self.healthy.load(Ordering::Acquire) {
                return Err("sink indisponível".into());
            }
            let current = self.pending.load(Ordering::Acquire);
            if current.saturating_add(entry_count) > self.max_pending {
                self.healthy.store(false, Ordering::Release);
                return Err(format!(
                    "{CHECKPOINT_QUEUE_OVERFLOW_ERROR} ({} > {})",
                    current.saturating_add(entry_count),
                    self.max_pending
                ));
            }
            self.pending.fetch_add(entry_count, Ordering::AcqRel);
            Ok(())
        }

        fn expand_capacity(
            &self,
            _new_capacity_entries: u64,
            _encoded_header: &[u8],
        ) -> Result<(), String> {
            self.health_check()
        }

        fn flush_disk_checkpoint(&self) -> Result<(), String> {
            self.health_check()?;
            self.pending.store(0, Ordering::Release);
            Ok(())
        }

        fn health_check(&self) -> Result<(), String> {
            if self.healthy.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("sink em estado fail-closed".into())
            }
        }

        fn pending_checkpoint_entries(&self) -> usize {
            self.pending.load(Ordering::Acquire)
        }

        fn abort(&self) {
            self.healthy.store(false, Ordering::Release);
        }
    }

    #[test]
    fn journal_sink_contract_fails_closed_when_queue_exceeds_limit() {
        let sink: &dyn JournalSink = &BoundedContractSink::new(2);
        assert!(sink.health_check().is_ok());
        assert!(sink.write_rt_batch(0, &[0u8; 160], 1, true).is_ok());
        assert_eq!(sink.pending_checkpoint_entries(), 1);
        assert!(sink.write_rt_batch(1, &[0u8; 160], 1, true).is_ok());
        assert_eq!(sink.pending_checkpoint_entries(), 2);

        let err = sink
            .write_rt_batch(2, &[0u8; 160], 1, true)
            .expect_err("exceder limite da fila de checkpoint deve falhar fechado");
        assert!(
            err.contains(CHECKPOINT_QUEUE_OVERFLOW_ERROR),
            "mensagem inesperada: {err}"
        );
        assert!(
            sink.health_check().is_err(),
            "health_check deve permanecer fail-closed após estouro da fila"
        );
    }

    #[test]
    fn shm_journal_path_derivation_is_deterministic_and_honors_override() {
        let disk = Path::new("/tmp/arkhe-test-journal.mmap-journal");
        let override_dir = Path::new("/mnt/dax-nvdimm");
        let p1 = shm_journal_path_for_disk(disk, Some(override_dir));
        let p2 = shm_journal_path_for_disk(disk, Some(override_dir));
        assert_eq!(p1, p2);
        assert!(p1.starts_with(override_dir));

        #[cfg(unix)]
        if Path::new("/dev/shm").is_dir() {
            let default_shm = shm_journal_path_for_disk(disk, None);
            assert!(default_shm.starts_with("/dev/shm"));
        }
    }
}
