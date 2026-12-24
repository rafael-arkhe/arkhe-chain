//! Coletor assíncrono desacoplado de telemetria gNMI (`100 ms`) e `network tap` com
//! publicação de snapshots imutáveis em buffer de leitura lock-free.
//!
//! Inspirado no desacoplamento hot-path/background de [`crate::journal_sink`] e no layout
//! de slots atômicos de [`crate::rt_frame_shm`], mantém `#![deny(unsafe_code)]` e garante
//! leituras sem `Mutex`/`RwLock` no caminho crítico do [`crate::photonic_evidence::PhotonicFinalitySink`].

use arkhe_core::photonic::{
    PhotonicEvidenceError, PhotonicSnapshotProvider, PhotonicTelemetrySnapshot,
    DEFAULT_GNMI_POLL_INTERVAL_MS,
};
use arkhe_core::Digest32;
use async_trait::async_trait;
use std::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

/// Número de slots rotativos no buffer de leitura lock-free (potência de 2).
const SNAPSHOT_BUFFER_SLOTS: usize = 4;

/// Número de palavras `u64` por snapshot codificado no slot atômico (`14 * 8 = 112` bytes).
const SNAPSHOT_WORDS: usize = 14;

/// Sentinela indicando que nenhum snapshot foi publicado ainda no buffer lock-free.
const NO_ACTIVE_SLOT: usize = usize::MAX;

/// Limite máximo de tentativas de leitura otimista antes de falhar fechado.
const MAX_LOCK_FREE_READ_RETRIES: usize = 16;

/// Contadores atômicos de operação do buffer lock-free e do coletor gNMI.
#[derive(Debug, Default)]
pub struct PhotonicCollectorTelemetry {
    /// Total de snapshots imutáveis publicados com sucesso no buffer lock-free.
    pub published_snapshots: AtomicU64,
    /// Total de ciclos de polling gNMI executados pelo coletor assíncrono.
    pub poll_cycles: AtomicU64,
    /// Total de falhas de coleta na fonte gNMI/network tap.
    pub source_errors: AtomicU64,
    /// Total de retentativas por escrita concorrente observadas em leituras lock-free.
    pub torn_read_retries: AtomicU64,
}

struct AtomicSnapshotSlot {
    /// Contador de seqlock: `0` = vazio, ímpar = escrita em andamento, par (>0) = estável.
    version: AtomicU64,
    words: [AtomicU64; SNAPSHOT_WORDS],
}

impl AtomicSnapshotSlot {
    fn new_empty() -> Self {
        Self {
            version: AtomicU64::new(0),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn write_words(&self, encoded: &[u64; SNAPSHOT_WORDS]) {
        for (slot_word, &val) in self.words.iter().zip(encoded.iter()) {
            slot_word.store(val, Ordering::Relaxed);
        }
    }

    #[inline]
    fn read_words(&self) -> [u64; SNAPSHOT_WORDS] {
        std::array::from_fn(|i| self.words[i].load(Ordering::Relaxed))
    }
}

#[inline]
fn encode_snapshot_words(snapshot: &PhotonicTelemetrySnapshot) -> [u64; SNAPSHOT_WORDS] {
    let tx_rx = (snapshot.tx_power_dbm_milli as u32 as u64)
        | ((snapshot.rx_power_dbm_milli as u32 as u64) << 32);
    let temp_flags = snapshot.temperature_mc as u32 as u64;
    let port = snapshot.port_id_hash.as_bytes();
    let io = snapshot.io_fingerprint.as_bytes();

    [
        snapshot.sequence,
        snapshot.observed_at_ms,
        snapshot.poll_interval_ms,
        snapshot.pre_fec_ber_e12,
        tx_rx,
        temp_flags,
        u64::from_le_bytes([
            port[0], port[1], port[2], port[3], port[4], port[5], port[6], port[7],
        ]),
        u64::from_le_bytes([
            port[8], port[9], port[10], port[11], port[12], port[13], port[14], port[15],
        ]),
        u64::from_le_bytes([
            port[16], port[17], port[18], port[19], port[20], port[21], port[22], port[23],
        ]),
        u64::from_le_bytes([
            port[24], port[25], port[26], port[27], port[28], port[29], port[30], port[31],
        ]),
        u64::from_le_bytes([io[0], io[1], io[2], io[3], io[4], io[5], io[6], io[7]]),
        u64::from_le_bytes([io[8], io[9], io[10], io[11], io[12], io[13], io[14], io[15]]),
        u64::from_le_bytes([
            io[16], io[17], io[18], io[19], io[20], io[21], io[22], io[23],
        ]),
        u64::from_le_bytes([
            io[24], io[25], io[26], io[27], io[28], io[29], io[30], io[31],
        ]),
    ]
}

#[inline]
fn decode_snapshot_words(words: &[u64; SNAPSHOT_WORDS]) -> PhotonicTelemetrySnapshot {
    let tx_power_dbm_milli = (words[4] as u32) as i32;
    let rx_power_dbm_milli = ((words[4] >> 32) as u32) as i32;
    let temperature_mc = (words[5] as u32) as i32;

    let mut port_bytes = [0u8; 32];
    port_bytes[0..8].copy_from_slice(&words[6].to_le_bytes());
    port_bytes[8..16].copy_from_slice(&words[7].to_le_bytes());
    port_bytes[16..24].copy_from_slice(&words[8].to_le_bytes());
    port_bytes[24..32].copy_from_slice(&words[9].to_le_bytes());

    let mut io_bytes = [0u8; 32];
    io_bytes[0..8].copy_from_slice(&words[10].to_le_bytes());
    io_bytes[8..16].copy_from_slice(&words[11].to_le_bytes());
    io_bytes[16..24].copy_from_slice(&words[12].to_le_bytes());
    io_bytes[24..32].copy_from_slice(&words[13].to_le_bytes());

    PhotonicTelemetrySnapshot {
        sequence: words[0],
        observed_at_ms: words[1],
        poll_interval_ms: words[2],
        pre_fec_ber_e12: words[3],
        tx_power_dbm_milli,
        rx_power_dbm_milli,
        temperature_mc,
        port_id_hash: Digest32::new(port_bytes),
        io_fingerprint: Digest32::new(io_bytes),
    }
}

/// Buffer multi-slot de leitura lock-free para snapshots imutáveis de telemetria fotônica.
///
/// Leitores nunca adquirem `Mutex` ou `RwLock` durante a leitura do snapshot: consultam
/// `active_slot` com `Ordering::Acquire` e verificam o seqlock atômico do slot com `fence`.
/// Escritores são serializados exclusivamente no caminho de escrita para preservar a
/// integridade do seqlock sob publicações concorrentes.
pub struct LockFreePhotonicSnapshotBuffer {
    slots: [AtomicSnapshotSlot; SNAPSHOT_BUFFER_SLOTS],
    active_slot: AtomicUsize,
    write_guard: Mutex<usize>,
    healthy: AtomicBool,
    last_error: RwLock<Option<String>>,
    telemetry: Arc<PhotonicCollectorTelemetry>,
}

impl Default for LockFreePhotonicSnapshotBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LockFreePhotonicSnapshotBuffer {
    /// Cria um buffer lock-free vazio e inicialmente saudável (sem snapshots publicados).
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicSnapshotSlot::new_empty()),
            active_slot: AtomicUsize::new(NO_ACTIVE_SLOT),
            write_guard: Mutex::new(0),
            healthy: AtomicBool::new(true),
            last_error: RwLock::new(None),
            telemetry: Arc::new(PhotonicCollectorTelemetry::default()),
        }
    }

    /// Publica um novo snapshot imutável no próximo slot inativo e promove-o atomicamente.
    pub fn publish(&self, snapshot: PhotonicTelemetrySnapshot) {
        let encoded = encode_snapshot_words(&snapshot);
        let mut cursor = match self.write_guard.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let slot_idx = *cursor % SNAPSHOT_BUFFER_SLOTS;
        *cursor = cursor.wrapping_add(1);

        let slot = &self.slots[slot_idx];
        // Transição para versão ímpar (escrita em progresso).
        slot.version.fetch_add(1, Ordering::AcqRel);
        slot.write_words(&encoded);
        // Barreira de publicação: torna todas as palavras visíveis antes da versão par.
        slot.version.fetch_add(1, Ordering::Release);
        self.active_slot.store(slot_idx, Ordering::Release);
        self.healthy.store(true, Ordering::Release);
        if let Ok(mut err) = self.last_error.write() {
            *err = None;
        }
        self.telemetry
            .published_snapshots
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Marca o buffer em estado não saudável (fail-closed) com o motivo registrado.
    pub fn record_source_error(&self, reason: impl Into<String>) {
        let msg = reason.into();
        self.telemetry.source_errors.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut err) = self.last_error.write() {
            *err = Some(msg);
        }
        self.healthy.store(false, Ordering::Release);
    }

    /// Retorna referência compartilhada para a telemetria atômica do buffer/coletor.
    pub fn telemetry(&self) -> Arc<PhotonicCollectorTelemetry> {
        Arc::clone(&self.telemetry)
    }

    /// Lê de forma lock-free o snapshot imutável mais recente publicado no buffer.
    pub fn read_latest(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError> {
        if !self.healthy.load(Ordering::Acquire) {
            let reason = self
                .last_error
                .read()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "coletor gNMI em estado degradado".to_owned());
            return Err(PhotonicEvidenceError::CollectorUnavailable(reason));
        }

        for _ in 0..MAX_LOCK_FREE_READ_RETRIES {
            let idx = self.active_slot.load(Ordering::Acquire);
            if idx == NO_ACTIVE_SLOT || idx >= SNAPSHOT_BUFFER_SLOTS {
                return Ok(None);
            }
            let slot = &self.slots[idx];
            let v1 = slot.version.load(Ordering::Acquire);
            if v1 == 0 || (v1 & 1) == 1 {
                self.telemetry
                    .torn_read_retries
                    .fetch_add(1, Ordering::Relaxed);
                std::hint::spin_loop();
                continue;
            }
            let words = slot.read_words();
            fence(Ordering::Acquire);
            let v2 = slot.version.load(Ordering::Acquire);
            if v1 == v2 {
                return Ok(Some(decode_snapshot_words(&words)));
            }
            self.telemetry
                .torn_read_retries
                .fetch_add(1, Ordering::Relaxed);
            std::hint::spin_loop();
        }

        Err(PhotonicEvidenceError::CollectorUnavailable(
            "leitura lock-free do buffer fotônico excedeu o limite de tentativas".into(),
        ))
    }
}

impl PhotonicSnapshotProvider for LockFreePhotonicSnapshotBuffer {
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError> {
        self.read_latest()
    }

    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
}

/// Handle leve e clonável de leitura lock-free que implementa [`PhotonicSnapshotProvider`].
#[derive(Clone)]
pub struct PhotonicSnapshotReader {
    buffer: Arc<LockFreePhotonicSnapshotBuffer>,
}

impl PhotonicSnapshotReader {
    /// Cria um leitor acoplado a um [`LockFreePhotonicSnapshotBuffer`] existente.
    pub fn new(buffer: Arc<LockFreePhotonicSnapshotBuffer>) -> Self {
        Self { buffer }
    }

    /// Retorna a telemetria atômica do coletor associado.
    pub fn telemetry(&self) -> Arc<PhotonicCollectorTelemetry> {
        self.buffer.telemetry()
    }
}

impl PhotonicSnapshotProvider for PhotonicSnapshotReader {
    fn latest_snapshot(&self) -> Result<Option<PhotonicTelemetrySnapshot>, PhotonicEvidenceError> {
        self.buffer.read_latest()
    }

    fn is_healthy(&self) -> bool {
        self.buffer.is_healthy()
    }
}

/// Fonte assíncrona de telemetria gNMI (100 ms) + fingerprint de I/O via `network tap`.
#[async_trait]
pub trait PhotonicTelemetrySource: Send + Sync {
    /// Coleta uma nova amostra consolidada de telemetria óptica gNMI e fingerprint de I/O.
    async fn sample(&self) -> Result<PhotonicTelemetrySnapshot, String>;
}

/// Configuração do coletor assíncrono desacoplado de telemetria fotônica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhotonicTelemetryCollectorConfig {
    /// Intervalo entre ciclos de coleta gNMI (padrão `100 ms`).
    pub poll_interval: Duration,
    /// Quando `true` (padrão), qualquer erro de coleta marca o buffer como indisponível (fail-closed).
    pub fail_closed_on_source_error: bool,
}

impl Default for PhotonicTelemetryCollectorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(DEFAULT_GNMI_POLL_INTERVAL_MS),
            fail_closed_on_source_error: true,
        }
    }
}

/// Coletor assíncrono desacoplado que consulta periodicamente a fonte gNMI/network tap
/// (`100 ms` por padrão) e publica snapshots imutáveis no [`LockFreePhotonicSnapshotBuffer`].
pub struct PhotonicTelemetryCollector {
    buffer: Arc<LockFreePhotonicSnapshotBuffer>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    worker: Option<JoinHandle<()>>,
}

impl PhotonicTelemetryCollector {
    /// Inicia a tarefa assíncrona de coleta periódica em background no runtime `tokio` atual.
    pub fn start(
        source: Arc<dyn PhotonicTelemetrySource>,
        config: PhotonicTelemetryCollectorConfig,
    ) -> Self {
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let worker_buffer = Arc::clone(&buffer);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_notify = Arc::clone(&shutdown_notify);
        let poll_interval = config.poll_interval.max(Duration::from_millis(1));
        let fail_closed_on_source_error = config.fail_closed_on_source_error;

        let worker = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(poll_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = worker_notify.notified() => {
                        break;
                    }
                    _ = ticker.tick() => {
                        if worker_shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        worker_buffer
                            .telemetry
                            .poll_cycles
                            .fetch_add(1, Ordering::Relaxed);
                        match source.sample().await {
                            Ok(snapshot) => {
                                worker_buffer.publish(snapshot);
                            }
                            Err(err) => {
                                if fail_closed_on_source_error {
                                    worker_buffer.record_source_error(err);
                                } else {
                                    worker_buffer
                                        .telemetry
                                        .source_errors
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        });

        Self {
            buffer,
            shutdown,
            shutdown_notify,
            worker: Some(worker),
        }
    }

    /// Retorna um leitor lock-free clonável para acoplamento ao [`crate::photonic_evidence::PhotonicFinalitySink`].
    pub fn reader(&self) -> PhotonicSnapshotReader {
        PhotonicSnapshotReader::new(Arc::clone(&self.buffer))
    }

    /// Retorna o buffer lock-free subjacente (útil para diagnóstico e testes determinísticos).
    pub fn buffer(&self) -> Arc<LockFreePhotonicSnapshotBuffer> {
        Arc::clone(&self.buffer)
    }

    /// Retorna os contadores atômicos de telemetria do coletor.
    pub fn telemetry(&self) -> Arc<PhotonicCollectorTelemetry> {
        self.buffer.telemetry()
    }

    /// Encerra cooperativamente o coletor assíncrono em background.
    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.worker.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for PhotonicTelemetryCollector {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(handle) = self.worker.take() {
            handle.abort();
        }
    }
}
