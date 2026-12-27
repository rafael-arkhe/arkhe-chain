//! Coletor assíncrono desacoplado de telemetria gNMI (`100 ms`) e `network tap` com
//! publicação de snapshots imutáveis em buffer de leitura lock-free.
//!
//! Inspirado no desacoplamento hot-path/background de [`crate::journal_sink`] e no layout
//! de slots atômicos de [`crate::rt_frame_shm`], mantém `#![deny(unsafe_code)]`, implementa
//! diretamente a trait canônica [`arkhe_core::photonic::PhotonicEvidenceProvider`] (`100 ms`
//! e `u64` `pre_fec_ber_e12`, sem ponto flutuante) e garante leituras sem `Mutex`/`RwLock`
//! no caminho crítico de [`crate::ContainmentGate::authorize_photonic_act_with_evidence`].

use arkhe_core::photonic::{
    FinalityReceipt, GnmiTelemetrySample, OpticalCandidateAct, OpticalIoFingerprint,
    PhotonicEvidenceProvider, PhotonicFinalityError, PhotonicPolicyEnvelope, PhotonicRejectionCode,
    GNMI_TELEMETRY_CADENCE_MS,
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

/// Número de palavras `u64` por amostra codificada no slot atômico (`16 * 8 = 128` bytes).
const SNAPSHOT_WORDS: usize = 16;

/// Sentinela indicando que nenhuma amostra foi publicada ainda no buffer lock-free.
const NO_ACTIVE_SLOT: usize = usize::MAX;

/// Limite máximo de tentativas de leitura otimista antes de falhar fechado.
const MAX_LOCK_FREE_READ_RETRIES: usize = 16;

/// Identificador padrão do stream gNMI para o coletor lock-free.
pub const DEFAULT_LOCK_FREE_GNMI_STREAM_ID: &str = "gnmi-lockfree-collector";

/// Identificador padrão do network tap óptico para o coletor lock-free.
pub const DEFAULT_LOCK_FREE_OPTICAL_TAP_ID: &str = "optical-tap-lockfree";

/// Amostra imutável e determinística (`Copy`, inteiros + `Digest32`, sem `f64`) produzida pelo
/// coletor assíncrono gNMI (`<= 100 ms`) + network tap óptico para publicação lock-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhotonicCollectorSample {
    /// Sequência monotônica atribuída à amostra pelo coletor.
    pub sequence: u64,
    /// Cadência configurada do stream gNMI em milissegundos (`1..=100`).
    pub cadence_ms: u64,
    /// Timestamp monotônico da coleta gNMI em nanossegundos.
    pub sampled_at_ns: u64,
    /// `pre-FEC BER` atual escalado em `1e12` (`u64` determinístico).
    pub pre_fec_ber_e12: u64,
    /// `pre-FEC BER` de linha de base escalado em `1e12` (`u64` determinístico).
    pub baseline_ber_e12: u64,
    /// Janela temporal da tendência entre `baseline_ber_e12` e `pre_fec_ber_e12` (em segundos, `> 0`).
    pub observation_window_secs: u64,
    /// Drift observado no ponto de bias do modulador TFLN (mV, com sinal).
    pub tfln_bias_drift_mv: i32,
    /// Potência óptica medida (mW).
    pub measured_power_mw: u32,
    /// Temperatura medida do pacote/chiplet (°C).
    pub measured_temp_c: i32,
    /// Fingerprint criptográfico do hardware/pacote óptico.
    pub hardware_fingerprint: Digest32,
    /// Digest BLAKE3 do egresso observado no network tap óptico para reconciliação V1/H5.
    pub observed_egress_digest: Digest32,
}

impl PhotonicCollectorSample {
    /// Projeta a amostra lock-free no contrato canônico [`GnmiTelemetrySample`].
    pub fn to_gnmi_sample(&self, stream_id: impl Into<String>) -> GnmiTelemetrySample {
        GnmiTelemetrySample {
            stream_id: stream_id.into(),
            cadence_ms: self.cadence_ms,
            sampled_at_ns: self.sampled_at_ns,
            pre_fec_ber_e12: self.pre_fec_ber_e12,
            baseline_ber_e12: self.baseline_ber_e12,
            observation_window_secs: self.observation_window_secs,
            tfln_bias_drift_mv: self.tfln_bias_drift_mv,
            measured_power_mw: self.measured_power_mw,
            measured_temp_c: self.measured_temp_c,
            hardware_fingerprint: self.hardware_fingerprint,
        }
    }
}

/// Contadores atômicos de operação do buffer lock-free e do coletor gNMI.
#[derive(Debug, Default)]
pub struct PhotonicCollectorTelemetry {
    /// Total de amostras imutáveis publicadas com sucesso no buffer lock-free.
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
fn encode_sample_words(sample: &PhotonicCollectorSample) -> [u64; SNAPSHOT_WORDS] {
    let bias_and_power =
        (sample.tfln_bias_drift_mv as u32 as u64) | ((sample.measured_power_mw as u64) << 32);
    let temp_word = sample.measured_temp_c as u32 as u64;
    let hw = sample.hardware_fingerprint.as_bytes();
    let egress = sample.observed_egress_digest.as_bytes();

    [
        sample.sequence,
        sample.cadence_ms,
        sample.sampled_at_ns,
        sample.pre_fec_ber_e12,
        sample.baseline_ber_e12,
        sample.observation_window_secs,
        bias_and_power,
        temp_word,
        u64::from_le_bytes([hw[0], hw[1], hw[2], hw[3], hw[4], hw[5], hw[6], hw[7]]),
        u64::from_le_bytes([hw[8], hw[9], hw[10], hw[11], hw[12], hw[13], hw[14], hw[15]]),
        u64::from_le_bytes([
            hw[16], hw[17], hw[18], hw[19], hw[20], hw[21], hw[22], hw[23],
        ]),
        u64::from_le_bytes([
            hw[24], hw[25], hw[26], hw[27], hw[28], hw[29], hw[30], hw[31],
        ]),
        u64::from_le_bytes([
            egress[0], egress[1], egress[2], egress[3], egress[4], egress[5], egress[6], egress[7],
        ]),
        u64::from_le_bytes([
            egress[8], egress[9], egress[10], egress[11], egress[12], egress[13], egress[14],
            egress[15],
        ]),
        u64::from_le_bytes([
            egress[16], egress[17], egress[18], egress[19], egress[20], egress[21], egress[22],
            egress[23],
        ]),
        u64::from_le_bytes([
            egress[24], egress[25], egress[26], egress[27], egress[28], egress[29], egress[30],
            egress[31],
        ]),
    ]
}

#[inline]
fn decode_sample_words(words: &[u64; SNAPSHOT_WORDS]) -> PhotonicCollectorSample {
    let tfln_bias_drift_mv = (words[6] as u32) as i32;
    let measured_power_mw = (words[6] >> 32) as u32;
    let measured_temp_c = (words[7] as u32) as i32;

    let mut hw_bytes = [0u8; 32];
    hw_bytes[0..8].copy_from_slice(&words[8].to_le_bytes());
    hw_bytes[8..16].copy_from_slice(&words[9].to_le_bytes());
    hw_bytes[16..24].copy_from_slice(&words[10].to_le_bytes());
    hw_bytes[24..32].copy_from_slice(&words[11].to_le_bytes());

    let mut egress_bytes = [0u8; 32];
    egress_bytes[0..8].copy_from_slice(&words[12].to_le_bytes());
    egress_bytes[8..16].copy_from_slice(&words[13].to_le_bytes());
    egress_bytes[16..24].copy_from_slice(&words[14].to_le_bytes());
    egress_bytes[24..32].copy_from_slice(&words[15].to_le_bytes());

    PhotonicCollectorSample {
        sequence: words[0],
        cadence_ms: words[1],
        sampled_at_ns: words[2],
        pre_fec_ber_e12: words[3],
        baseline_ber_e12: words[4],
        observation_window_secs: words[5],
        tfln_bias_drift_mv,
        measured_power_mw,
        measured_temp_c,
        hardware_fingerprint: Digest32::new(hw_bytes),
        observed_egress_digest: Digest32::new(egress_bytes),
    }
}

/// Buffer multi-slot de leitura lock-free para amostras imutáveis de telemetria fotônica.
///
/// Leitores nunca adquirem `Mutex` ou `RwLock` durante a leitura nominal do snapshot: consultam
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
    stream_id: String,
    tap_id: String,
}

impl Default for LockFreePhotonicSnapshotBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl LockFreePhotonicSnapshotBuffer {
    /// Cria um buffer lock-free vazio e inicialmente saudável (sem amostras publicadas).
    pub fn new() -> Self {
        Self::with_ids(
            DEFAULT_LOCK_FREE_GNMI_STREAM_ID,
            DEFAULT_LOCK_FREE_OPTICAL_TAP_ID,
        )
    }

    /// Cria um buffer lock-free vazio com identificadores explícitos de stream gNMI e network tap.
    pub fn with_ids(stream_id: impl Into<String>, tap_id: impl Into<String>) -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicSnapshotSlot::new_empty()),
            active_slot: AtomicUsize::new(NO_ACTIVE_SLOT),
            write_guard: Mutex::new(0),
            healthy: AtomicBool::new(true),
            last_error: RwLock::new(None),
            telemetry: Arc::new(PhotonicCollectorTelemetry::default()),
            stream_id: stream_id.into(),
            tap_id: tap_id.into(),
        }
    }

    /// Publica uma nova amostra imutável no próximo slot inativo e promove-a atomicamente.
    ///
    /// Caso `write_guard` esteja envenenado (`PoisonError`), falha fechado via
    /// [`Self::record_source_error`] sem publicar a amostra nem reativar `healthy`.
    pub fn publish(&self, sample: PhotonicCollectorSample) {
        let encoded = encode_sample_words(&sample);
        let mut cursor = match self.write_guard.lock() {
            Ok(guard) => guard,
            Err(_) => {
                self.record_source_error(
                    "write_guard do buffer fotônico lock-free envenenado (fail-closed)",
                );
                return;
            }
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

    /// Indica se o buffer está saudável para emissão de evidência fotônica.
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }

    /// Lê de forma lock-free a amostra imutável mais recente publicada no buffer.
    pub fn read_latest(&self) -> Result<Option<PhotonicCollectorSample>, PhotonicFinalityError> {
        if !self.healthy.load(Ordering::Acquire) {
            let reason = self
                .last_error
                .read()
                .ok()
                .and_then(|g| g.clone())
                .unwrap_or_else(|| "coletor gNMI em estado degradado".to_owned());
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                format!("coletor gNMI lock-free indisponível (fail-closed): {reason}"),
            ));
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
                return Ok(Some(decode_sample_words(&words)));
            }
            self.telemetry
                .torn_read_retries
                .fetch_add(1, Ordering::Relaxed);
            std::hint::spin_loop();
        }

        Err(PhotonicFinalityError::new(
            PhotonicRejectionCode::RejectedTelemetryMissing,
            "leitura lock-free do buffer fotônico excedeu o limite de tentativas (fail-closed)",
        ))
    }
}

impl PhotonicEvidenceProvider for LockFreePhotonicSnapshotBuffer {
    fn latest_gnmi_sample(
        &self,
        _act: &OpticalCandidateAct,
        _envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError> {
        Ok(self
            .read_latest()?
            .map(|sample| sample.to_gnmi_sample(self.stream_id.clone())))
    }

    fn capture_io_fingerprint(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError> {
        let Some(sample) = self.read_latest().map_err(|err| {
            PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedFingerprintMismatch,
                format!(
                    "network tap lock-free indisponível (fail-closed): {}",
                    err.detail
                ),
            )
        })?
        else {
            return Ok(None);
        };
        if sample.observed_egress_digest == Digest32::ZERO {
            return Ok(None);
        }
        Ok(Some(OpticalIoFingerprint {
            tap_id: self.tap_id.clone(),
            route: act.route.clone(),
            tenant: act.tenant.clone(),
            wavelength_id: envelope.wavelength_id.clone(),
            switch_port: envelope.switch_port.clone(),
            egress_digest: sample.observed_egress_digest,
            receipt_digest: receipt.digest(),
            captured_at_ns: sample.sampled_at_ns,
        }))
    }
}

/// Handle leve e clonável de leitura lock-free que implementa [`PhotonicEvidenceProvider`]
/// para acoplamento direto ao [`crate::ContainmentGate::with_photonic_evidence_provider`].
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

    /// Lê a amostra lock-free mais recente publicada no buffer.
    pub fn latest_sample(&self) -> Result<Option<PhotonicCollectorSample>, PhotonicFinalityError> {
        self.buffer.read_latest()
    }

    /// Indica se o coletor associado está saudável.
    pub fn is_healthy(&self) -> bool {
        self.buffer.is_healthy()
    }
}

impl PhotonicEvidenceProvider for PhotonicSnapshotReader {
    fn latest_gnmi_sample(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
    ) -> Result<Option<GnmiTelemetrySample>, PhotonicFinalityError> {
        self.buffer.latest_gnmi_sample(act, envelope)
    }

    fn capture_io_fingerprint(
        &self,
        act: &OpticalCandidateAct,
        envelope: &PhotonicPolicyEnvelope,
        receipt: &FinalityReceipt,
    ) -> Result<Option<OpticalIoFingerprint>, PhotonicFinalityError> {
        self.buffer.capture_io_fingerprint(act, envelope, receipt)
    }
}

/// Fonte assíncrona de telemetria gNMI (`<= 100 ms`) + fingerprint de I/O via `network tap`.
#[async_trait]
pub trait PhotonicTelemetrySource: Send + Sync {
    /// Coleta uma nova amostra consolidada de telemetria óptica gNMI e fingerprint de I/O.
    async fn sample(&self) -> Result<PhotonicCollectorSample, String>;
}

/// Configuração endurecida (fail-closed) do coletor assíncrono desacoplado de telemetria fotônica.
///
/// Rejeita qualquer cadência nula ou superior ao teto canônico de `100 ms`
/// ([`GNMI_TELEMETRY_CADENCE_MS`]) e não expõe modo fail-open em caso de erro da fonte gNMI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhotonicTelemetryCollectorConfig {
    /// Intervalo entre ciclos de coleta gNMI (`1 ns..=100 ms`, padrão `100 ms`).
    poll_interval: Duration,
    /// Identificador do stream gNMI propagado em [`GnmiTelemetrySample::stream_id`].
    stream_id: String,
    /// Identificador do network tap óptico propagado em [`OpticalIoFingerprint::tap_id`].
    tap_id: String,
}

impl PhotonicTelemetryCollectorConfig {
    /// Constrói e valida uma configuração de coletor fotônico fail-closed.
    ///
    /// Rejeita `poll_interval == 0`, `poll_interval > Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS)`
    /// e identificadores vazios de stream gNMI ou network tap.
    pub fn try_new(
        poll_interval: Duration,
        stream_id: impl Into<String>,
        tap_id: impl Into<String>,
    ) -> Result<Self, PhotonicFinalityError> {
        let config = Self {
            poll_interval,
            stream_id: stream_id.into(),
            tap_id: tap_id.into(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Valida de forma fail-closed os invariantes de cadência (`0 < poll_interval <= 100 ms`)
    /// e os identificadores de stream gNMI e network tap.
    pub fn validate(&self) -> Result<(), PhotonicFinalityError> {
        let max_interval = Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS);
        if self.poll_interval.is_zero() || self.poll_interval > max_interval {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                format!(
                    "cadência do coletor gNMI inválida ({:?}); intervalo permitido é (0, {} ms] (fail-closed)",
                    self.poll_interval, GNMI_TELEMETRY_CADENCE_MS
                ),
            ));
        }
        if self.stream_id.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "stream_id do coletor gNMI ausente (fail-closed)",
            ));
        }
        if self.tap_id.trim().is_empty() {
            return Err(PhotonicFinalityError::new(
                PhotonicRejectionCode::RejectedTelemetryMissing,
                "tap_id do coletor óptico ausente (fail-closed)",
            ));
        }
        Ok(())
    }

    /// Retorna o intervalo validado entre ciclos de coleta gNMI (`<= 100 ms`).
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }

    /// Retorna o identificador do stream gNMI configurado.
    pub fn stream_id(&self) -> &str {
        &self.stream_id
    }

    /// Retorna o identificador do network tap óptico configurado.
    pub fn tap_id(&self) -> &str {
        &self.tap_id
    }
}

impl Default for PhotonicTelemetryCollectorConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(GNMI_TELEMETRY_CADENCE_MS),
            stream_id: DEFAULT_LOCK_FREE_GNMI_STREAM_ID.to_owned(),
            tap_id: DEFAULT_LOCK_FREE_OPTICAL_TAP_ID.to_owned(),
        }
    }
}

/// Coletor assíncrono desacoplado que consulta periodicamente a fonte gNMI/network tap
/// (`<= 100 ms`) e publica amostras imutáveis no [`LockFreePhotonicSnapshotBuffer`].
pub struct PhotonicTelemetryCollector {
    buffer: Arc<LockFreePhotonicSnapshotBuffer>,
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    worker: Option<JoinHandle<()>>,
}

impl PhotonicTelemetryCollector {
    /// Valida a configuração (`0 < poll_interval <= 100 ms`) e inicia a tarefa assíncrona de
    /// coleta periódica em background no runtime `tokio` atual, sempre em modo fail-closed.
    pub fn try_start(
        source: Arc<dyn PhotonicTelemetrySource>,
        config: PhotonicTelemetryCollectorConfig,
    ) -> Result<Self, PhotonicFinalityError> {
        config.validate()?;
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::with_ids(
            config.stream_id,
            config.tap_id,
        ));
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());

        let worker_buffer = Arc::clone(&buffer);
        let worker_shutdown = Arc::clone(&shutdown);
        let worker_notify = Arc::clone(&shutdown_notify);
        let poll_interval = config.poll_interval;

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
                            Ok(sample) => {
                                if sample.cadence_ms == 0
                                    || sample.cadence_ms > GNMI_TELEMETRY_CADENCE_MS
                                {
                                    worker_buffer.record_source_error(format!(
                                        "amostra gNMI com cadência inválida ({} ms > {} ms); rejeitada fail-closed",
                                        sample.cadence_ms, GNMI_TELEMETRY_CADENCE_MS
                                    ));
                                } else {
                                    worker_buffer.publish(sample);
                                }
                            }
                            Err(err) => {
                                worker_buffer.record_source_error(err);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            buffer,
            shutdown,
            shutdown_notify,
            worker: Some(worker),
        })
    }

    /// Retorna um leitor lock-free clonável que implementa [`PhotonicEvidenceProvider`] para
    /// acoplamento direto ao [`crate::ContainmentGate::with_photonic_evidence_provider`].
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_fixture(sequence: u64) -> PhotonicCollectorSample {
        PhotonicCollectorSample {
            sequence,
            cadence_ms: GNMI_TELEMETRY_CADENCE_MS,
            sampled_at_ns: 10_000_000_000 + sequence,
            pre_fec_ber_e12: 20,
            baseline_ber_e12: 20,
            observation_window_secs: 60,
            tfln_bias_drift_mv: 2,
            measured_power_mw: 250,
            measured_temp_c: 65,
            hardware_fingerprint: Digest32::blake3(b"test:collector:hw", b"pkg-01"),
            observed_egress_digest: Digest32::blake3(b"test:collector:egress", b"route-01"),
        }
    }

    #[test]
    fn publish_fails_closed_on_poisoned_write_guard() {
        let buffer = Arc::new(LockFreePhotonicSnapshotBuffer::new());
        let first = sample_fixture(1);
        buffer.publish(first);
        assert!(buffer.is_healthy());
        assert_eq!(
            buffer
                .telemetry()
                .published_snapshots
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(buffer.read_latest().expect("leitura nominal"), Some(first));

        // Envenena explicitamente `write_guard` por meio de panic sob o lock.
        let poison_target = Arc::clone(&buffer);
        let join = std::thread::spawn(move || {
            let _guard = poison_target
                .write_guard
                .lock()
                .expect("lock inicial de write_guard");
            panic!("envenenamento controlado de write_guard para teste fail-closed");
        });
        assert!(join.join().is_err());

        // Nova publicação deve falhar fechado via `record_source_error`, sem publicar nem restaurar saúde.
        buffer.publish(sample_fixture(2));

        assert!(
            !buffer.is_healthy(),
            "buffer deve permanecer não saudável (fail-closed) quando write_guard está envenenado"
        );
        assert_eq!(
            buffer
                .telemetry()
                .published_snapshots
                .load(Ordering::Relaxed),
            1,
            "amostra pós-envenenamento não pode ser publicada"
        );
        assert!(
            buffer.telemetry().source_errors.load(Ordering::Relaxed) >= 1,
            "record_source_error deve contabilizar a falha de write_guard envenenado"
        );
        let err = buffer
            .read_latest()
            .expect_err("leitura após write_guard envenenado deve falhar fechado");
        assert_eq!(err.code, PhotonicRejectionCode::RejectedTelemetryMissing);
        assert!(
            err.detail.contains("envenenado"),
            "detalhe de erro deve preservar causa do envenenamento: {}",
            err.detail
        );
    }
}
