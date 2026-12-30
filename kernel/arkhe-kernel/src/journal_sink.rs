//! Interface `JournalSink` para separar a escrita síncrona em memória compartilhada
//! persistente (`/dev/shm` ou backend DAX) no hot path de 1 kHz (`AAE-6`) do
//! checkpointing assíncrono em lote para o journal em disco (`AAE-2`, `AAE-3`).
//!
//! Mantém `#![deny(unsafe_code)]` e garante semântica fail-closed quando o backlog
//! de replicação excede o limite configurado ou quando o worker de checkpoint falha.

use crate::authorized_action_executor::CachePadded;
use crate::authorized_action_executor::{
    write_exact_at, JOURNAL_ENTRY_BYTES, JOURNAL_HEADER_BYTES,
};
use crate::rt_frame_shm::{RtFrameKind, RtFrameRecord, RtFrameShm, RT_FRAME_SHM_SLOT_COUNT};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::Duration;

/// Intervalo máximo de coalescência em lote do worker de checkpoint em disco.
const CHECKPOINT_COALESCE_INTERVAL: Duration = Duration::from_millis(10);
/// Capacidade máxima de quadros drenados do `RtFrameShm` por iteração do worker de checkpoint.
const RING_DRAIN_BATCH_LIMIT: usize = 1_024;
/// Limiar padrão de entradas acumuladas para acordar antecipadamente o worker de checkpoint.
const DEFAULT_CHECKPOINT_NOTIFY_THRESHOLD: usize = 1_024;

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
    /// Cria uma configuração com limite explícito de entradas pendentes na fila de checkpoint,
    /// limitado ao intervalo `[1, RT_FRAME_SHM_SLOT_COUNT]`.
    pub fn with_max_pending_entries(mut self, max_pending_entries: usize) -> Self {
        self.max_pending_entries = max_pending_entries.clamp(1, RT_FRAME_SHM_SLOT_COUNT);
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

    /// Enfileira de forma não-bloqueante (lock-free em ring-buffer SHM, sem `pwrite`,
    /// `Mutex` ou `Condvar` por entrada no modo `RealtimeShmAsyncFlush`) uma entrada já
    /// codificada no formato final do journal (`JOURNAL_ENTRY_BYTES` com `CRC32C`),
    /// garantindo visibilidade em SHM antes do retorno, preservando o orçamento atômico
    /// `max_pending_entries` fail-closed e a drenagem síncrona obrigatória em
    /// `flush_disk_checkpoint()` / `Drop`.
    fn try_enqueue_rt_frame(
        &self,
        start_sequence: u64,
        encoded_entry: &[u8; JOURNAL_ENTRY_BYTES],
        kind: RtFrameKind,
    ) -> Result<(), String> {
        self.write_rt_batch(
            start_sequence,
            encoded_entry,
            1,
            matches!(kind, RtFrameKind::NonceReserveSync),
        )
    }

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

    /// Pausa ou retoma o worker de checkpoint em testes determinísticos.
    #[cfg(test)]
    fn set_checkpoint_paused_for_test(&self, _paused: bool) {}

    /// Injeta falha de E/S no `fdatasync` do worker de checkpoint em testes determinísticos.
    #[cfg(test)]
    fn inject_io_error_for_test(&self) {}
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

type OpReply = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

enum CheckpointOp {
    Expand {
        new_len: u64,
        header: Vec<u8>,
        reply: OpReply,
    },
    Flush {
        reply: OpReply,
    },
    Shutdown {
        flush: bool,
    },
}

struct PendingDiskWrites {
    buf: Vec<u8>,
    segments: VecDeque<(u64, usize, usize)>,
    control_ops: VecDeque<CheckpointOp>,
}

impl PendingDiskWrites {
    fn with_capacity(buf_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(buf_bytes),
            segments: VecDeque::with_capacity(16),
            control_ops: VecDeque::with_capacity(8),
        }
    }

    fn is_empty(&self) -> bool {
        self.segments.is_empty() && self.control_ops.is_empty()
    }

    fn push_write(&mut self, offset: u64, data: &[u8], entry_count: usize) {
        self.buf.extend_from_slice(data);
        if let Some((last_off, last_len, last_entries)) = self.segments.back_mut() {
            if last_off.saturating_add(*last_len as u64) == offset {
                *last_len = last_len.saturating_add(data.len());
                *last_entries = last_entries.saturating_add(entry_count);
                return;
            }
        }
        self.segments.push_back((offset, data.len(), entry_count));
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.segments.clear();
        self.control_ops.clear();
    }
}

struct CheckpointSharedState {
    ring: Arc<RtFrameShm>,
    queue: Mutex<PendingDiskWrites>,
    queue_cv: Condvar,
    pending_entries: CachePadded<AtomicUsize>,
    urgent_ops: AtomicUsize,
    notify_threshold: usize,
    healthy: AtomicBool,
    aborted: AtomicBool,
    last_error: RwLock<Option<String>>,
    telemetry: Arc<JournalSinkTelemetry>,
    #[cfg(test)]
    pause_gate: (Mutex<bool>, Condvar),
    #[cfg(test)]
    inject_io_error: AtomicBool,
}

impl CheckpointSharedState {
    fn record_error(&self, err: &str) {
        self.healthy.store(false, Ordering::Release);
        if let Ok(mut guard) = self.last_error.write() {
            if guard.is_none() {
                *guard = Some(err.to_owned());
            }
        }
    }

    fn current_error(&self) -> Option<String> {
        self.last_error.read().ok().and_then(|g| g.clone())
    }
}

fn reply_op(reply: &OpReply, result: Result<(), String>) {
    if let Ok(mut guard) = reply.0.lock() {
        *guard = Some(result);
        reply.1.notify_all();
    }
}

fn wait_op_reply(reply: &OpReply) -> Result<(), String> {
    let mut guard = reply
        .0
        .lock()
        .map_err(|_| "lock de resposta do checkpoint em disco envenenado".to_owned())?;
    while guard.is_none() {
        guard = reply
            .1
            .wait(guard)
            .map_err(|_| "condvar de resposta do checkpoint em disco envenenada".to_owned())?;
    }
    guard
        .take()
        .unwrap_or_else(|| Err("resposta ausente do worker de checkpoint em disco".into()))
}

fn open_fresh_shm_file(
    shm_path: &Path,
    total_bytes: u64,
    encoded_header: &[u8],
) -> Result<File, String> {
    if let Some(parent) = shm_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("falha ao criar diretório SHM {}: {e}", parent.display()))?;
        }
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let file = open_opts.open(shm_path).map_err(|e| {
        format!(
            "falha ao abrir journal RT em SHM {}: {e}",
            shm_path.display()
        )
    })?;
    file.set_len(total_bytes)
        .map_err(|e| format!("falha ao pré-alocar journal RT em SHM: {e}"))?;
    // Pré-falha páginas físicas de 4 KiB no tmpfs/SHM durante a abertura (cold path)
    // para eliminar minor page faults e jitter de alocação de página no hot path RT.
    let prefault_limit = total_bytes.min(8 * 1024 * 1024);
    let zero_chunk = [0u8; 64 * 1024];
    let mut offset = 0u64;
    while offset < prefault_limit {
        let len = ((prefault_limit - offset) as usize).min(zero_chunk.len());
        write_exact_at(&file, &zero_chunk[..len], offset)
            .map_err(|e| format!("falha ao pré-falhar páginas do journal RT em SHM: {e}"))?;
        offset += len as u64;
    }
    write_exact_at(&file, encoded_header, 0)
        .map_err(|e| format!("falha ao gravar cabeçalho do journal RT em SHM: {e}"))?;
    Ok(file)
}

#[inline]
fn entry_sequence_from_encoded(payload: &[u8; JOURNAL_ENTRY_BYTES]) -> u64 {
    u64::from_le_bytes([
        payload[8],
        payload[9],
        payload[10],
        payload[11],
        payload[12],
        payload[13],
        payload[14],
        payload[15],
    ])
}

fn drain_ring_into_pending(
    ring: &RtFrameShm,
    ring_buf: &mut Vec<RtFrameRecord>,
    shm_file: &File,
    target_disk_batch: Option<&mut PendingDiskWrites>,
) -> Result<usize, String> {
    ring_buf.clear();
    let last_ticket = ring
        .try_drain_ready_into(ring_buf, RING_DRAIN_BATCH_LIMIT)
        .map_err(|e| format!("falha ao drenar quadros RT do RtFrameShm: {e}"))?;
    if ring_buf.is_empty() {
        return Ok(0);
    }
    if ring_buf.len() > 1 {
        ring_buf.sort_unstable_by_key(|rec| entry_sequence_from_encoded(&rec.payload));
    }

    let mut shm_batch = PendingDiskWrites::with_capacity(ring_buf.len() * JOURNAL_ENTRY_BYTES);
    for rec in ring_buf.iter() {
        let seq = entry_sequence_from_encoded(&rec.payload);
        let offset = (JOURNAL_HEADER_BYTES as u64) + seq * (JOURNAL_ENTRY_BYTES as u64);
        shm_batch.push_write(offset, &rec.payload, 1);
    }

    let mut cursor = 0usize;
    let mut disk_batch = target_disk_batch;
    while let Some((offset, len, entry_count)) = shm_batch.segments.pop_front() {
        let slice = &shm_batch.buf[cursor..cursor + len];
        cursor += len;
        write_exact_at(shm_file, slice, offset)
            .map_err(|e| format!("falha ao replicar lote RT no SHM (offset {offset}): {e}"))?;
        if let Some(ref mut disk) = disk_batch {
            disk.push_write(offset, slice, entry_count);
        }
    }
    if last_ticket > ring.completed_ticket() {
        ring.publish_completed(last_ticket);
    }
    Ok(ring_buf.len())
}

fn run_checkpoint_worker(disk_file: File, shm_file: File, shared: Arc<CheckpointSharedState>) {
    let mut local_batch = PendingDiskWrites::with_capacity(JOURNAL_ENTRY_BYTES * 2_048);
    let mut ring_buf: Vec<RtFrameRecord> = Vec::with_capacity(RING_DRAIN_BATCH_LIMIT);
    loop {
        #[cfg(test)]
        {
            if let Ok(mut paused) = shared.pause_gate.0.lock() {
                while *paused {
                    if shared.aborted.load(Ordering::Acquire) {
                        break;
                    }
                    paused = match shared.pause_gate.1.wait(paused) {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                }
            }
        }

        local_batch.clear();
        {
            let mut guard = match shared.queue.lock() {
                Ok(g) => g,
                Err(_) => {
                    shared.record_error("fila do worker de checkpoint em disco envenenada");
                    return;
                }
            };
            loop {
                let has_urgent = shared.urgent_ops.load(Ordering::Acquire) > 0;
                let pending = shared.pending_entries.load(Ordering::Acquire);
                let ring_ready = shared.ring.has_pending();
                if has_urgent || pending >= shared.notify_threshold || ring_ready {
                    break;
                }
                if guard.is_empty() {
                    let (next_guard, _timeout) = match shared
                        .queue_cv
                        .wait_timeout(guard, CHECKPOINT_COALESCE_INTERVAL)
                    {
                        Ok(pair) => pair,
                        Err(_) => {
                            shared.record_error(
                                "condvar do worker de checkpoint em disco envenenada",
                            );
                            return;
                        }
                    };
                    guard = next_guard;
                    if shared.ring.has_pending()
                        || shared.urgent_ops.load(Ordering::Acquire) > 0
                        || !guard.is_empty()
                    {
                        break;
                    }
                } else {
                    let (next_guard, timeout) = match shared
                        .queue_cv
                        .wait_timeout(guard, CHECKPOINT_COALESCE_INTERVAL)
                    {
                        Ok(pair) => pair,
                        Err(_) => {
                            shared.record_error(
                                "condvar do worker de checkpoint em disco envenenada",
                            );
                            return;
                        }
                    };
                    guard = next_guard;
                    if timeout.timed_out() {
                        break;
                    }
                }
            }
            std::mem::swap(&mut *guard, &mut local_batch);
        }

        #[cfg(test)]
        {
            if let Ok(mut paused) = shared.pause_gate.0.lock() {
                while *paused {
                    if shared.aborted.load(Ordering::Acquire) {
                        break;
                    }
                    paused = match shared.pause_gate.1.wait(paused) {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                }
            }
        }

        // Drena todos os quadros lock-free prontos no RtFrameShm para SHM + fila de disco.
        if shared.healthy.load(Ordering::Acquire) {
            loop {
                match drain_ring_into_pending(
                    &shared.ring,
                    &mut ring_buf,
                    &shm_file,
                    Some(&mut local_batch),
                ) {
                    Ok(0) => break,
                    Ok(_) => {
                        if !shared.ring.has_pending() {
                            break;
                        }
                    }
                    Err(msg) => {
                        shared.record_error(&msg);
                        break;
                    }
                }
            }
        }

        let mut pending_written_entries = 0usize;
        let mut wrote_any = false;
        let mut should_exit = false;

        // 1. Grava todos os segmentos contíguos pendentes em disco antes de ops de controle.
        if shared.healthy.load(Ordering::Acquire) && !local_batch.segments.is_empty() {
            let mut cursor = 0usize;
            while let Some((offset, len, entry_count)) = local_batch.segments.pop_front() {
                let slice = &local_batch.buf[cursor..cursor + len];
                cursor += len;
                if let Err(e) = write_exact_at(&disk_file, slice, offset) {
                    let msg = format!(
                        "falha ao replicar lote coalescido no journal em disco (offset {offset}): {e}"
                    );
                    shared.record_error(&msg);
                    break;
                }
                pending_written_entries = pending_written_entries.saturating_add(entry_count);
                wrote_any = true;
            }
        }

        let flush_pending_writes = |disk_file: &File,
                                    shared: &CheckpointSharedState,
                                    wrote_any: &mut bool,
                                    pending_written_entries: &mut usize,
                                    forced: bool|
         -> Result<(), String> {
            if !*wrote_any && !forced {
                return Ok(());
            }
            #[cfg(test)]
            let sync_res = if shared.inject_io_error.load(Ordering::Acquire) {
                Err(std::io::Error::other(
                    "erro de E/S injetado no worker assíncrono de fdatasync",
                ))
            } else {
                disk_file.sync_data()
            };
            #[cfg(not(test))]
            let sync_res = disk_file.sync_data();
            sync_res.map_err(|e| {
                let msg = format!("falha no fdatasync em lote do checkpoint em disco: {e}");
                shared.record_error(&msg);
                msg
            })?;
            shared
                .telemetry
                .steady_state_sync_data_calls
                .fetch_add(1, Ordering::Relaxed);
            if forced {
                shared
                    .telemetry
                    .forced_sync_data_calls
                    .fetch_add(1, Ordering::Relaxed);
            }
            if *pending_written_entries > 0 {
                shared
                    .pending_entries
                    .fetch_sub(*pending_written_entries, Ordering::AcqRel);
                *pending_written_entries = 0;
            }
            *wrote_any = false;
            Ok(())
        };

        while let Some(op) = local_batch.control_ops.pop_front() {
            match op {
                CheckpointOp::Expand {
                    new_len,
                    header,
                    reply,
                } => {
                    shared.urgent_ops.fetch_sub(1, Ordering::AcqRel);
                    if !shared.healthy.load(Ordering::Acquire) {
                        let err = shared
                            .current_error()
                            .unwrap_or_else(|| "worker de checkpoint em disco indisponível".into());
                        reply_op(&reply, Err(err));
                        continue;
                    }
                    let res = (|| -> Result<(), String> {
                        flush_pending_writes(
                            &disk_file,
                            &shared,
                            &mut wrote_any,
                            &mut pending_written_entries,
                            false,
                        )?;
                        disk_file.set_len(new_len).map_err(|e| {
                            let msg = format!("falha ao expandir journal mmap em disco: {e}");
                            shared.record_error(&msg);
                            msg
                        })?;
                        disk_file.sync_all().map_err(|e| {
                            let msg = format!(
                                "falha no fsync de expansão de tamanho do journal mmap: {e}"
                            );
                            shared.record_error(&msg);
                            msg
                        })?;
                        shared
                            .telemetry
                            .expansion_sync_all_barriers
                            .fetch_add(1, Ordering::Relaxed);
                        write_exact_at(&disk_file, &header, 0).map_err(|e| {
                            let msg = format!("falha ao atualizar cabeçalho do journal mmap: {e}");
                            shared.record_error(&msg);
                            msg
                        })?;
                        disk_file.sync_all().map_err(|e| {
                            let msg = format!(
                                "falha no fsync de cabeçalho após expansão do journal mmap: {e}"
                            );
                            shared.record_error(&msg);
                            msg
                        })?;
                        shared
                            .telemetry
                            .expansion_sync_all_barriers
                            .fetch_add(1, Ordering::Relaxed);
                        shm_file.set_len(new_len).map_err(|e| {
                            let msg = format!("falha ao expandir journal RT em SHM: {e}");
                            shared.record_error(&msg);
                            msg
                        })?;
                        write_exact_at(&shm_file, &header, 0).map_err(|e| {
                            let msg =
                                format!("falha ao atualizar cabeçalho do journal RT em SHM: {e}");
                            shared.record_error(&msg);
                            msg
                        })?;
                        Ok(())
                    })();
                    reply_op(&reply, res);
                }
                CheckpointOp::Flush { reply } => {
                    shared.urgent_ops.fetch_sub(1, Ordering::AcqRel);
                    if !shared.healthy.load(Ordering::Acquire) {
                        let err = shared
                            .current_error()
                            .unwrap_or_else(|| "worker de checkpoint em disco indisponível".into());
                        reply_op(&reply, Err(err));
                        continue;
                    }
                    let res = flush_pending_writes(
                        &disk_file,
                        &shared,
                        &mut wrote_any,
                        &mut pending_written_entries,
                        true,
                    );
                    reply_op(&reply, res);
                }
                CheckpointOp::Shutdown { flush } => {
                    shared.urgent_ops.fetch_sub(1, Ordering::AcqRel);
                    if flush && shared.healthy.load(Ordering::Acquire) {
                        let _ = flush_pending_writes(
                            &disk_file,
                            &shared,
                            &mut wrote_any,
                            &mut pending_written_entries,
                            false,
                        );
                    }
                    should_exit = true;
                    break;
                }
            }
        }

        if !should_exit && wrote_any && shared.healthy.load(Ordering::Acquire) {
            let _ = flush_pending_writes(
                &disk_file,
                &shared,
                &mut wrote_any,
                &mut pending_written_entries,
                false,
            );
        }

        if should_exit {
            while let Some(remaining) = local_batch.control_ops.pop_front() {
                match remaining {
                    CheckpointOp::Expand { reply, .. } | CheckpointOp::Flush { reply } => {
                        reply_op(
                            &reply,
                            Err(shared
                                .current_error()
                                .unwrap_or_else(|| "worker de checkpoint encerrado".into())),
                        );
                    }
                    CheckpointOp::Shutdown { .. } => {}
                }
            }
            return;
        }
    }
}

/// Implementação concreta de [`JournalSink`]: escrita síncrona em SHM/tmpfs (ou DAX)
/// no hot path de 1 kHz e replicação assíncrona em lote para o journal em disco via
/// thread dedicada `arkhe-journal-ckpt`.
pub struct ShmDiskCheckpointSink {
    shm_path: PathBuf,
    shm_file: File,
    max_pending_entries: usize,
    shared: Arc<CheckpointSharedState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ShmDiskCheckpointSink {
    /// Inicializa o arquivo SHM persistente e inicia a thread dedicada de checkpoint em disco,
    /// assumindo posse exclusiva do descritor `disk_file` (já bloqueado via `try_lock`).
    pub fn start(
        disk_file: File,
        disk_path: &Path,
        capacity_entries: u64,
        encoded_header: &[u8],
        config: &JournalSinkConfig,
        telemetry: Arc<JournalSinkTelemetry>,
        ring: Arc<RtFrameShm>,
    ) -> Result<Self, String> {
        let shm_path = shm_journal_path_for_disk(disk_path, config.shm_dir.as_deref());
        let total_bytes =
            (JOURNAL_HEADER_BYTES as u64) + capacity_entries * (JOURNAL_ENTRY_BYTES as u64);
        let shm_file = open_fresh_shm_file(&shm_path, total_bytes, encoded_header)?;
        let worker_shm_file = shm_file
            .try_clone()
            .map_err(|e| format!("falha ao clonar descritor SHM para worker de checkpoint: {e}"))?;

        let max_pending_entries = config.max_pending_entries.clamp(1, RT_FRAME_SHM_SLOT_COUNT);
        let notify_threshold = DEFAULT_CHECKPOINT_NOTIFY_THRESHOLD
            .min(max_pending_entries / 2)
            .max(1);

        let shared = Arc::new(CheckpointSharedState {
            ring,
            queue: Mutex::new(PendingDiskWrites::with_capacity(
                JOURNAL_ENTRY_BYTES * 2_048,
            )),
            queue_cv: Condvar::new(),
            pending_entries: CachePadded(AtomicUsize::new(0)),
            urgent_ops: AtomicUsize::new(0),
            notify_threshold,
            healthy: AtomicBool::new(true),
            aborted: AtomicBool::new(false),
            last_error: RwLock::new(None),
            telemetry,
            #[cfg(test)]
            pause_gate: (Mutex::new(false), Condvar::new()),
            #[cfg(test)]
            inject_io_error: AtomicBool::new(false),
        });

        let worker_shared = Arc::clone(&shared);
        let worker = std::thread::Builder::new()
            .name("arkhe-journal-ckpt".to_owned())
            .spawn(move || run_checkpoint_worker(disk_file, worker_shm_file, worker_shared))
            .map_err(|e| format!("falha ao iniciar thread de checkpoint em disco: {e}"))?;

        Ok(Self {
            shm_path,
            shm_file,
            max_pending_entries,
            shared,
            worker: Mutex::new(Some(worker)),
        })
    }

    /// Retorna o caminho do arquivo SHM/DAX ativo no hot path.
    pub fn shm_path(&self) -> &Path {
        &self.shm_path
    }
}

impl JournalSink for ShmDiskCheckpointSink {
    fn write_rt_batch(
        &self,
        start_sequence: u64,
        encoded_batch: &[u8],
        entry_count: usize,
        _requires_sync: bool,
    ) -> Result<(), String> {
        self.health_check()?;
        if entry_count == 0 {
            return Ok(());
        }
        let expected_bytes = entry_count.saturating_mul(JOURNAL_ENTRY_BYTES);
        if encoded_batch.len() != expected_bytes {
            let msg = format!(
                "tamanho inválido de lote RT: esperado {expected_bytes} bytes para {entry_count} entradas, obtido {}",
                encoded_batch.len()
            );
            self.shared.record_error(&msg);
            return Err(msg);
        }

        // Reserva atômica do orçamento de backlog (fail-closed se exceder o limite configurado).
        let prev_pending = self
            .shared
            .pending_entries
            .fetch_add(entry_count, Ordering::AcqRel);
        let new_pending = prev_pending.saturating_add(entry_count);
        if new_pending > self.max_pending_entries {
            self.shared
                .pending_entries
                .fetch_sub(entry_count, Ordering::AcqRel);
            let msg = format!(
                "{CHECKPOINT_QUEUE_OVERFLOW_ERROR} ({new_pending} > {})",
                self.max_pending_entries
            );
            self.shared.record_error(&msg);
            return Err(msg);
        }

        let start_offset =
            (JOURNAL_HEADER_BYTES as u64) + start_sequence * (JOURNAL_ENTRY_BYTES as u64);
        if let Err(e) = write_exact_at(&self.shm_file, encoded_batch, start_offset) {
            self.shared
                .pending_entries
                .fetch_sub(entry_count, Ordering::AcqRel);
            let msg = format!("falha ao gravar lote RT no SHM (entrada {start_sequence}): {e}");
            self.shared.record_error(&msg);
            return Err(msg);
        }
        self.shared
            .telemetry
            .rt_shm_writes
            .fetch_add(entry_count as u64, Ordering::Relaxed);

        let mut queue = self.shared.queue.lock().map_err(|_| {
            self.shared
                .pending_entries
                .fetch_sub(entry_count, Ordering::AcqRel);
            let msg = "lock da fila de checkpoint em disco envenenado".to_owned();
            self.shared.record_error(&msg);
            msg
        })?;
        let was_empty = queue.is_empty();
        queue.push_write(start_offset, encoded_batch, entry_count);
        drop(queue);
        if was_empty || new_pending >= self.shared.notify_threshold {
            self.shared.queue_cv.notify_one();
        }
        Ok(())
    }

    fn try_enqueue_rt_frame(
        &self,
        _start_sequence: u64,
        encoded_entry: &[u8; JOURNAL_ENTRY_BYTES],
        kind: RtFrameKind,
    ) -> Result<(), String> {
        self.health_check()?;

        // Reserva atômica do orçamento de backlog (fail-closed se exceder o limite configurado).
        let prev_pending = self.shared.pending_entries.fetch_add(1, Ordering::AcqRel);
        let new_pending = prev_pending.saturating_add(1);
        if new_pending > self.max_pending_entries {
            self.shared.pending_entries.fetch_sub(1, Ordering::AcqRel);
            let msg = format!(
                "{CHECKPOINT_QUEUE_OVERFLOW_ERROR} ({new_pending} > {})",
                self.max_pending_entries
            );
            self.shared.record_error(&msg);
            return Err(msg);
        }

        if let Err(e) = self.shared.ring.enqueue_lock_free(kind, encoded_entry) {
            self.shared.pending_entries.fetch_sub(1, Ordering::AcqRel);
            let msg = format!("falha ao enfileirar entrada RT no RtFrameShm: {e}");
            self.shared.record_error(&msg);
            return Err(msg);
        }
        self.shared
            .telemetry
            .rt_shm_writes
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn expand_capacity(
        &self,
        new_capacity_entries: u64,
        encoded_header: &[u8],
    ) -> Result<(), String> {
        self.health_check()?;
        let new_len =
            (JOURNAL_HEADER_BYTES as u64) + new_capacity_entries * (JOURNAL_ENTRY_BYTES as u64);

        let reply: OpReply = Arc::new((Mutex::new(None), Condvar::new()));
        {
            let mut queue = self.shared.queue.lock().map_err(|_| {
                let msg = "lock da fila de checkpoint em disco envenenado".to_owned();
                self.shared.record_error(&msg);
                msg
            })?;
            self.shared.urgent_ops.fetch_add(1, Ordering::AcqRel);
            queue.control_ops.push_back(CheckpointOp::Expand {
                new_len,
                header: encoded_header.to_vec(),
                reply: Arc::clone(&reply),
            });
        }
        self.shared.queue_cv.notify_one();
        wait_op_reply(&reply)
    }

    fn flush_disk_checkpoint(&self) -> Result<(), String> {
        self.health_check()?;
        let reply: OpReply = Arc::new((Mutex::new(None), Condvar::new()));
        {
            let mut queue = self.shared.queue.lock().map_err(|_| {
                let msg = "lock da fila de checkpoint em disco envenenado".to_owned();
                self.shared.record_error(&msg);
                msg
            })?;
            self.shared.urgent_ops.fetch_add(1, Ordering::AcqRel);
            queue.control_ops.push_back(CheckpointOp::Flush {
                reply: Arc::clone(&reply),
            });
        }
        self.shared.queue_cv.notify_one();
        wait_op_reply(&reply)
    }

    fn health_check(&self) -> Result<(), String> {
        if !self.shared.healthy.load(Ordering::Acquire) {
            return Err(self
                .shared
                .current_error()
                .unwrap_or_else(|| "sink de checkpoint em disco indisponível".into()));
        }
        Ok(())
    }

    fn pending_checkpoint_entries(&self) -> usize {
        self.shared.pending_entries.load(Ordering::Acquire)
    }

    fn abort(&self) {
        self.shared.aborted.store(true, Ordering::Release);
        self.shared.healthy.store(false, Ordering::Release);
        // Preserva os quadros já publicados no RtFrameShm no arquivo SHM persistente
        // (sem replicar para o disco) para reidratação fail-closed na próxima abertura.
        let mut ring_buf = Vec::with_capacity(RING_DRAIN_BATCH_LIMIT);
        while let Ok(drained) =
            drain_ring_into_pending(&self.shared.ring, &mut ring_buf, &self.shm_file, None)
        {
            if drained == 0 {
                break;
            }
        }
        #[cfg(test)]
        {
            if let Ok(mut paused) = self.shared.pause_gate.0.lock() {
                *paused = false;
                self.shared.pause_gate.1.notify_all();
            }
        }
        if let Ok(mut queue) = self.shared.queue.lock() {
            self.shared.urgent_ops.fetch_add(1, Ordering::AcqRel);
            queue
                .control_ops
                .push_back(CheckpointOp::Shutdown { flush: false });
        }
        self.shared.queue_cv.notify_one();
    }

    #[cfg(test)]
    fn set_checkpoint_paused_for_test(&self, paused: bool) {
        if let Ok(mut guard) = self.shared.pause_gate.0.lock() {
            *guard = paused;
            if !paused {
                self.shared.pause_gate.1.notify_all();
            }
        }
    }

    #[cfg(test)]
    fn inject_io_error_for_test(&self) {
        self.shared.inject_io_error.store(true, Ordering::Release);
    }
}

impl Drop for ShmDiskCheckpointSink {
    fn drop(&mut self) {
        let should_flush = self.shared.healthy.load(Ordering::Acquire)
            && !self.shared.aborted.load(Ordering::Acquire);
        #[cfg(test)]
        {
            if let Ok(mut paused) = self.shared.pause_gate.0.lock() {
                *paused = false;
                self.shared.pause_gate.1.notify_all();
            }
        }
        if let Ok(mut queue) = self.shared.queue.lock() {
            self.shared.urgent_ops.fetch_add(1, Ordering::AcqRel);
            queue.control_ops.push_back(CheckpointOp::Shutdown {
                flush: should_flush,
            });
        }
        self.shared.queue_cv.notify_one();
        if let Ok(mut worker) = self.worker.lock() {
            if let Some(handle) = worker.take() {
                let _ = handle.join();
            }
        }
        // Somente remove o arquivo SHM se todos os lotes foram checkpointados com sucesso no disco.
        // Em abort/crash, o arquivo SHM permanece disponível para reidratação na próxima abertura.
        if should_flush && self.shared.healthy.load(Ordering::Acquire) {
            let _ = std::fs::remove_file(&self.shm_path);
        }
    }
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
    fn journal_sink_try_enqueue_rt_frame_contract_fails_closed_on_overflow() {
        let sink: &dyn JournalSink = &BoundedContractSink::new(2);
        let frame = [0u8; JOURNAL_ENTRY_BYTES];
        assert!(sink
            .try_enqueue_rt_frame(0, &frame, RtFrameKind::NonceReserveSync)
            .is_ok());
        assert_eq!(sink.pending_checkpoint_entries(), 1);
        assert!(sink
            .try_enqueue_rt_frame(1, &frame, RtFrameKind::NonceCompleteDeferred)
            .is_ok());
        assert_eq!(sink.pending_checkpoint_entries(), 2);

        let err = sink
            .try_enqueue_rt_frame(2, &frame, RtFrameKind::NonceReserveSync)
            .expect_err("exceder max_pending_entries em try_enqueue_rt_frame deve falhar fechado");
        assert!(
            err.contains(CHECKPOINT_QUEUE_OVERFLOW_ERROR),
            "mensagem inesperada: {err}"
        );
        assert!(
            sink.health_check().is_err(),
            "health_check deve permanecer fail-closed após estouro em try_enqueue_rt_frame"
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

    #[test]
    fn journal_sink_config_clamps_max_pending_entries_to_ring_capacity() {
        assert_eq!(
            JournalSinkConfig::default()
                .with_max_pending_entries(0)
                .max_pending_entries,
            1
        );
        assert_eq!(
            JournalSinkConfig::default()
                .with_max_pending_entries(256)
                .max_pending_entries,
            256
        );
        assert_eq!(
            JournalSinkConfig::default()
                .with_max_pending_entries(RT_FRAME_SHM_SLOT_COUNT)
                .max_pending_entries,
            RT_FRAME_SHM_SLOT_COUNT
        );
        assert_eq!(
            JournalSinkConfig::default()
                .with_max_pending_entries(RT_FRAME_SHM_SLOT_COUNT + 4_096)
                .max_pending_entries,
            RT_FRAME_SHM_SLOT_COUNT
        );
    }

    #[test]
    fn drain_ring_into_pending_fails_closed_on_corrupted_frame_kind() {
        let ring = RtFrameShm::new_in_memory();
        let payload = [0u8; JOURNAL_ENTRY_BYTES];
        ring.enqueue_lock_free(RtFrameKind::NonceReserveSync, &payload)
            .expect("enfileiramento inicial deve ter sucesso");
        ring.slots[0].kind.store(0xFE, Ordering::Release);

        let shm_path = std::env::temp_dir().join(format!(
            "arkhe-journal-sink-corrupt-kind-{}.shm",
            std::process::id()
        ));
        let shm_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&shm_path)
            .expect("deve abrir arquivo SHM temporário");

        let mut ring_buf = Vec::with_capacity(4);
        let err = drain_ring_into_pending(&ring, &mut ring_buf, &shm_file, None)
            .expect_err("drain_ring_into_pending deve falhar fechado em kind corrompido");
        assert!(
            err.contains("raw_kind=254"),
            "mensagem de erro deve detalhar kind corrompido: {err}"
        );
        assert_eq!(ring.completed_ticket(), 0);

        drop(shm_file);
        let _ = std::fs::remove_file(&shm_path);
    }

    #[test]
    fn shm_disk_checkpoint_sink_fails_closed_when_ring_is_saturated() {
        let ring = Arc::new(RtFrameShm::new_in_memory());
        let frame = [0u8; JOURNAL_ENTRY_BYTES];

        let unique = format!(
            "arkhe-journal-sink-sat-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("deve criar diretório temporário");
        let disk_path = dir.join("nonce.mmap-journal");
        let disk_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&disk_path)
            .expect("deve criar arquivo de disco temporário");
        let header = [0u8; JOURNAL_HEADER_BYTES];
        let config = JournalSinkConfig::default()
            .with_shm_dir(&dir)
            .with_max_pending_entries(RT_FRAME_SHM_SLOT_COUNT);
        let telemetry = Arc::new(JournalSinkTelemetry::default());

        let sink = ShmDiskCheckpointSink::start(
            disk_file,
            &disk_path,
            16,
            &header,
            &config,
            telemetry,
            Arc::clone(&ring),
        )
        .expect("deve iniciar ShmDiskCheckpointSink");

        // Pausa e estaciona o worker antes de saturar o ring para evitar qualquer drenagem concorrente.
        sink.set_checkpoint_paused_for_test(true);
        sink.shared.queue_cv.notify_all();
        std::thread::sleep(Duration::from_millis(25));

        for _ in 0..RT_FRAME_SHM_SLOT_COUNT {
            ring.enqueue_lock_free(RtFrameKind::NonceReserveSync, &frame)
                .expect("saturação inicial do ring-buffer deve ter sucesso");
        }

        let err = sink
            .try_enqueue_rt_frame(0, &frame, RtFrameKind::NonceReserveSync)
            .expect_err("try_enqueue_rt_frame com ring saturado deve falhar fechado");
        assert!(
            err.contains("saturado"),
            "erro deve propagar saturação de RtFrameShm: {err}"
        );
        assert_eq!(sink.pending_checkpoint_entries(), 0);
        assert!(
            sink.health_check().is_err(),
            "sink deve permanecer fail-closed após saturação do ring-buffer"
        );

        sink.abort();
        drop(sink);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shm_async_journal_sink_fails_closed_when_ring_saturates_above_slot_count() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-journal-sink-ring-sat-{}-{unique_ns}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("falha ao criar diretório temporário de teste");
        let disk_path = tmp_dir.join("journal.mmap-journal");
        let disk_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&disk_path)
            .expect("falha ao abrir arquivo temporário de journal em disco");

        let config = JournalSinkConfig::default()
            .with_shm_dir(&tmp_dir)
            .with_max_pending_entries(RT_FRAME_SHM_SLOT_COUNT + 1);
        let ring = Arc::new(RtFrameShm::new_in_memory());
        let telemetry = Arc::new(JournalSinkTelemetry::default());
        let header = [0u8; JOURNAL_HEADER_BYTES];

        let sink = ShmDiskCheckpointSink::start(
            disk_file,
            &disk_path,
            64,
            &header,
            &config,
            telemetry,
            Arc::clone(&ring),
        )
        .expect("inicialização do ShmDiskCheckpointSink deve suceder");
        let shm_path = sink.shm_path().to_path_buf();
        sink.set_checkpoint_paused_for_test(true);

        let frame = [0x3Cu8; JOURNAL_ENTRY_BYTES];
        for seq in 0..RT_FRAME_SHM_SLOT_COUNT {
            sink.try_enqueue_rt_frame(seq as u64, &frame, RtFrameKind::ControlCycleFrame)
                .expect("enfileiramento até RT_FRAME_SHM_SLOT_COUNT deve suceder");
        }
        assert_eq!(sink.pending_checkpoint_entries(), RT_FRAME_SHM_SLOT_COUNT);
        assert_eq!(ring.issued_ticket(), RT_FRAME_SHM_SLOT_COUNT as u64);

        let err = sink
            .try_enqueue_rt_frame(
                RT_FRAME_SHM_SLOT_COUNT as u64,
                &frame,
                RtFrameKind::ControlCycleFrame,
            )
            .expect_err("saturação do ring-buffer acima de RT_FRAME_SHM_SLOT_COUNT deve falhar fechado sem deadlock");
        assert!(
            err.contains(CHECKPOINT_QUEUE_OVERFLOW_ERROR)
                && err.contains(&RT_FRAME_SHM_SLOT_COUNT.to_string()),
            "mensagem inesperada de saturação do sink: {err}"
        );
        assert_eq!(
            sink.pending_checkpoint_entries(),
            RT_FRAME_SHM_SLOT_COUNT,
            "orçamento de pending_entries deve ser revertido quando o limite clamped é excedido"
        );
        assert_eq!(
            ring.issued_ticket(),
            RT_FRAME_SHM_SLOT_COUNT as u64,
            "producer_ticket não pode avançar quando o ring-buffer está saturado"
        );
        assert!(
            sink.health_check().is_err(),
            "health_check deve permanecer fail-closed após saturação do RtFrameShm"
        );

        drop(sink);
        let _ = std::fs::remove_file(&shm_path);
        let _ = std::fs::remove_file(&disk_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }
}
