//! Base temporal monotônica comum em nanossegundos e validador de skew (`PC-1`, `PC-2`).

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

/// Limiar padrão de desalinhamento temporal entre sensores (5 ms em nanossegundos).
pub const DEFAULT_MAX_SKEW_NS: u64 = 5_000_000;

/// Limite normativo `PC-2` de latência `capture -> timestamp` (0,2 ms em nanossegundos).
pub const MAX_CAPTURE_TO_TIMESTAMP_NS: u64 = 200_000;

/// Relógio monotônico compartilhado por todos os sensores do núcleo de percepção.
#[derive(Debug)]
pub struct MonotonicClock {
    #[cfg(not(target_arch = "wasm32"))]
    origin: std::time::Instant,
    #[cfg(target_arch = "wasm32")]
    synthetic_ns: AtomicU64,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock {
    /// Cria uma nova base temporal monotônica ancorada no instante atual.
    pub fn new() -> Self {
        Self {
            #[cfg(not(target_arch = "wasm32"))]
            origin: std::time::Instant::now(),
            #[cfg(target_arch = "wasm32")]
            synthetic_ns: AtomicU64::new(0),
        }
    }

    /// Retorna o instante monotônico atual em nanossegundos a partir da origem do relógio.
    #[inline]
    pub fn now_ns(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let elapsed = self.origin.elapsed();
            u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.synthetic_ns.fetch_add(1_000, Ordering::Relaxed)
        }
    }

    /// Captura o instante de aquisição e o instante de carimbo imediatamente após,
    /// retornando `(captured_at_ns, stamped_at_ns, capture_to_timestamp_ns)`.
    #[inline]
    pub fn stamp_capture(&self) -> CaptureTiming {
        let captured_at_ns = self.now_ns();
        let stamped_at_ns = self.now_ns();
        CaptureTiming {
            captured_at_ns,
            stamped_at_ns,
            capture_to_timestamp_ns: stamped_at_ns.saturating_sub(captured_at_ns),
        }
    }
}

/// Metadados de carimbo temporal atribuídos no ponto de captura do sensor (`PC-2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CaptureTiming {
    /// Instante monotônico de aquisição bruta do sensor (ns).
    pub captured_at_ns: u64,
    /// Instante monotônico em que o carimbo foi anexado à amostra (ns).
    pub stamped_at_ns: u64,
    /// Latência medida `capture -> timestamp` (ns).
    pub capture_to_timestamp_ns: u64,
}

/// Evento de telemetria emitido quando uma fusão é rejeitada por skew temporal (`PC-1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkewRejectionEvent {
    /// Timestamp da primeira modalidade sensorial (ns).
    pub timestamp_a_ns: u64,
    /// Timestamp da segunda modalidade sensorial (ns).
    pub timestamp_b_ns: u64,
    /// Diferença absoluta `|t_i - t_j|` (ns).
    pub skew_ns: u64,
    /// Limiar configurado que foi violado (ns).
    pub threshold_ns: u64,
}

/// Validador lock-free de alinhamento temporal entre sensores (`PC-1`).
#[derive(Debug)]
pub struct TemporalAlignmentValidator {
    max_skew_ns: u64,
    accepted_fusions: AtomicU64,
    rejected_fusions: AtomicU64,
    max_observed_skew_ns: AtomicU64,
}

impl TemporalAlignmentValidator {
    /// Cria um validador com limiar máximo de skew em nanossegundos.
    pub fn new(max_skew_ns: u64) -> Self {
        Self {
            max_skew_ns,
            accepted_fusions: AtomicU64::new(0),
            rejected_fusions: AtomicU64::new(0),
            max_observed_skew_ns: AtomicU64::new(0),
        }
    }

    /// Retorna o limiar configurado em nanossegundos.
    #[inline]
    pub fn max_skew_ns(&self) -> u64 {
        self.max_skew_ns
    }

    /// Valida se `|timestamp_a_ns - timestamp_b_ns| <= max_skew_ns`.
    /// Não realiza nenhuma alocação dinâmica nem usa locks bloqueantes.
    #[inline]
    pub fn validate_pair(
        &self,
        timestamp_a_ns: u64,
        timestamp_b_ns: u64,
    ) -> Result<u64, SkewRejectionEvent> {
        let skew_ns = timestamp_a_ns.abs_diff(timestamp_b_ns);
        self.record_max_skew(skew_ns);
        if skew_ns > self.max_skew_ns {
            self.rejected_fusions.fetch_add(1, Ordering::Relaxed);
            Err(SkewRejectionEvent {
                timestamp_a_ns,
                timestamp_b_ns,
                skew_ns,
                threshold_ns: self.max_skew_ns,
            })
        } else {
            self.accepted_fusions.fetch_add(1, Ordering::Relaxed);
            Ok(skew_ns)
        }
    }

    /// Valida um conjunto de timestamps sensoriais verificando o par mais distante.
    #[inline]
    pub fn validate_slice(&self, timestamps_ns: &[u64]) -> Result<u64, SkewRejectionEvent> {
        if timestamps_ns.len() < 2 {
            self.accepted_fusions.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }
        let mut min_ts = u64::MAX;
        let mut max_ts = 0u64;
        for &ts in timestamps_ns {
            if ts < min_ts {
                min_ts = ts;
            }
            if ts > max_ts {
                max_ts = ts;
            }
        }
        self.validate_pair(min_ts, max_ts)
    }

    /// Total de fusões aceitas dentro do limiar de skew.
    pub fn accepted_count(&self) -> u64 {
        self.accepted_fusions.load(Ordering::Relaxed)
    }

    /// Total de fusões rejeitadas por violação de skew.
    pub fn rejected_count(&self) -> u64 {
        self.rejected_fusions.load(Ordering::Relaxed)
    }

    /// Maior skew observado em nanossegundos.
    pub fn max_observed_skew_ns(&self) -> u64 {
        self.max_observed_skew_ns.load(Ordering::Relaxed)
    }

    #[inline]
    fn record_max_skew(&self, skew_ns: u64) {
        let mut current = self.max_observed_skew_ns.load(Ordering::Relaxed);
        while skew_ns > current {
            match self.max_observed_skew_ns.compare_exchange_weak(
                current,
                skew_ns,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }
}
