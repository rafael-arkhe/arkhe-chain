//! Fail-closed cross-instance correlated audit sink and emergent effect aggregator (Layer L10).

use arkhe_federation_proto::{
    validate_acal_tau_discipline, verify_correlated_audit_record, AcalEpistemicAttestation,
    CorrelatedAuditRecord, EffectVector, EmergentInvariantVerdict,
};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, RwLock,
    },
};
use tokio::sync::{mpsc, oneshot};

/// Limite padrão de instâncias distintas rastreadas simultaneamente no agregador emergente L10.
pub const DEFAULT_MAX_TRACKED_INSTANCES: usize = 4_096;

/// Policy budget governing aggregate emergent effects across fleet instances in a causal window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmergentPolicyBudget {
    /// Maximum cumulative risk cost (scaled by 1e6) across instances in the active window.
    pub max_risk_e6: u64,
    /// Maximum cumulative resource delta (scaled by 1e6) across instances in the active window.
    pub max_resource_e6: u64,
    /// Maximum cumulative blast radius (basis points, 0..=10_000) across instances.
    pub max_blast_radius_bps: u32,
    /// Maximum tolerated logical clock regression / skew before failing closed.
    pub max_clock_skew: u64,
    /// Número máximo de instâncias distintas rastreadas simultaneamente (mínimo fail-closed `1`).
    pub max_tracked_instances: usize,
}

impl Default for EmergentPolicyBudget {
    fn default() -> Self {
        Self {
            max_risk_e6: 1_000_000,
            max_resource_e6: 1_000_000,
            max_blast_radius_bps: 10_000,
            max_clock_skew: 64,
            max_tracked_instances: DEFAULT_MAX_TRACKED_INSTANCES,
        }
    }
}

impl EmergentPolicyBudget {
    /// Carrega limites do orçamento emergente de frota via variáveis de ambiente em modo fail-closed.
    pub fn from_env() -> Result<Self, String> {
        let mut budget = Self::default();
        if let Ok(raw) = std::env::var("ARKHE_EMERGENT_MAX_RISK_E6") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed
                    .parse::<u64>()
                    .map_err(|e| format!("FAIL_CLOSED: invalid ARKHE_EMERGENT_MAX_RISK_E6: {e}"))?;
                if parsed == 0 {
                    return Err("FAIL_CLOSED: ARKHE_EMERGENT_MAX_RISK_E6 must be > 0".into());
                }
                budget.max_risk_e6 = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_EMERGENT_MAX_RESOURCE_E6") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u64>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_EMERGENT_MAX_RESOURCE_E6: {e}")
                })?;
                if parsed == 0 {
                    return Err("FAIL_CLOSED: ARKHE_EMERGENT_MAX_RESOURCE_E6 must be > 0".into());
                }
                budget.max_resource_e6 = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_EMERGENT_MAX_BLAST_RADIUS_BPS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u32>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_EMERGENT_MAX_BLAST_RADIUS_BPS: {e}")
                })?;
                if parsed == 0 || parsed > 10_000 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_EMERGENT_MAX_BLAST_RADIUS_BPS must be in 1..=10000"
                            .into(),
                    );
                }
                budget.max_blast_radius_bps = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_EMERGENT_MAX_CLOCK_SKEW") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u64>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_EMERGENT_MAX_CLOCK_SKEW: {e}")
                })?;
                budget.max_clock_skew = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_EMERGENT_MAX_TRACKED_INSTANCES") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<usize>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_EMERGENT_MAX_TRACKED_INSTANCES: {e}")
                })?;
                if parsed == 0 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_EMERGENT_MAX_TRACKED_INSTANCES must be > 0".into(),
                    );
                }
                budget.max_tracked_instances = parsed;
            }
        }
        Ok(budget)
    }
}

/// Durable append-only sink for signed cross-instance [`CorrelatedAuditRecord`] envelopes.
#[async_trait]
pub trait CorrelatedAuditSink: Send + Sync {
    /// Appends a signed [`CorrelatedAuditRecord`] durably. Returns an error on persistence failure
    /// so callers fail closed without silent drops.
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String>;
}

/// Fail-closed aggregator evaluating composite [`EffectVector`]s across multiple fleet instances
/// before Layer 5 execution dispatch.
#[async_trait]
pub trait EmergentEffectAggregator: Send + Sync {
    /// Evaluates whether reserving `effect` stays within the global fleet policy budget.
    /// Returns `Ok(verdict)` with `verdict.allowed == false` when the aggregate exceeds policy,
    /// or `Err(...)` when the aggregator state is unavailable or desynchronized (fail-closed).
    async fn evaluate_and_reserve(
        &self,
        effect: EffectVector,
    ) -> Result<EmergentInvariantVerdict, String>;
}

/// Canonical JSON serialization of [`AcalEpistemicAttestation`] for NDJSON persistence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedAcalEpistemicAttestation {
    pub tau_label: String,
    pub provenance: String,
    pub ablation_integrity_ok: bool,
    pub calibration_error_e6: u64,
    #[serde(default)]
    pub attestation_digest_hex: String,
}

/// Canonical JSON serialization of a [`CorrelatedAuditRecord`] for append-only NDJSON persistence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedCorrelatedAuditLine {
    pub protocol_version: String,
    pub instance_id: String,
    pub region_id: String,
    pub correlation_id: String,
    pub logical_clock: u64,
    pub source_component: String,
    pub stage: String,
    pub intent_digest_hex: String,
    pub error_code: String,
    pub payload_digest_hex: String,
    pub prev_hash_hex: String,
    pub canonical_digest_hex: String,
    pub signer_public_key_hex: String,
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_attestation: Option<PersistedAcalEpistemicAttestation>,
}

impl PersistedCorrelatedAuditLine {
    #[must_use]
    pub fn from_proto(record: &CorrelatedAuditRecord) -> Self {
        Self {
            protocol_version: record.protocol_version.clone(),
            instance_id: record.instance_id.clone(),
            region_id: record.region_id.clone(),
            correlation_id: record.correlation_id.clone(),
            logical_clock: record.logical_clock,
            source_component: record.source_component.clone(),
            stage: record.stage.clone(),
            intent_digest_hex: hex::encode(&record.intent_digest),
            error_code: record.error_code.clone(),
            payload_digest_hex: hex::encode(&record.payload_digest),
            prev_hash_hex: hex::encode(&record.prev_hash),
            canonical_digest_hex: hex::encode(&record.canonical_digest),
            signer_public_key_hex: hex::encode(&record.signer_public_key),
            signature_hex: hex::encode(&record.signature),
            acal_attestation: record.acal_attestation.as_ref().map(|att| {
                PersistedAcalEpistemicAttestation {
                    tau_label: att.tau_label.clone(),
                    provenance: att.provenance.clone(),
                    ablation_integrity_ok: att.ablation_integrity_ok,
                    calibration_error_e6: att.calibration_error_e6,
                    attestation_digest_hex: hex::encode(&att.attestation_digest),
                }
            }),
        }
    }

    pub fn to_proto(&self) -> Result<CorrelatedAuditRecord, String> {
        let acal_attestation = match self.acal_attestation.as_ref() {
            Some(att) => Some(AcalEpistemicAttestation {
                tau_label: att.tau_label.clone(),
                provenance: att.provenance.clone(),
                ablation_integrity_ok: att.ablation_integrity_ok,
                calibration_error_e6: att.calibration_error_e6,
                attestation_digest: hex::decode(&att.attestation_digest_hex)
                    .map_err(|e| e.to_string())?,
            }),
            None => None,
        };
        Ok(CorrelatedAuditRecord {
            protocol_version: self.protocol_version.clone(),
            instance_id: self.instance_id.clone(),
            region_id: self.region_id.clone(),
            correlation_id: self.correlation_id.clone(),
            logical_clock: self.logical_clock,
            source_component: self.source_component.clone(),
            stage: self.stage.clone(),
            intent_digest: hex::decode(&self.intent_digest_hex).map_err(|e| e.to_string())?,
            error_code: self.error_code.clone(),
            payload_digest: hex::decode(&self.payload_digest_hex).map_err(|e| e.to_string())?,
            prev_hash: hex::decode(&self.prev_hash_hex).map_err(|e| e.to_string())?,
            canonical_digest: hex::decode(&self.canonical_digest_hex).map_err(|e| e.to_string())?,
            signer_public_key: hex::decode(&self.signer_public_key_hex)
                .map_err(|e| e.to_string())?,
            signature: hex::decode(&self.signature_hex).map_err(|e| e.to_string())?,
            acal_attestation,
        })
    }
}

/// Capacidade padrão da fila limitada do actor de escrita NDJSON.
pub const DEFAULT_NDJSON_AUDIT_QUEUE_CAPACITY: usize = 256;

/// Alias legado de compatibilidade para o limite padrão de flushes concorrentes.
pub const DEFAULT_MAX_CONCURRENT_FLUSHES: usize = 4;

/// Configuração fail-closed para o sink durável NDJSON (`NdjsonCorrelatedAuditSink`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NdjsonAuditSinkConfig {
    /// Capacidade máxima da fila limitada (`mpsc::channel`) entre produtores assíncronos
    /// e o actor de escrita dedicado em thread bloqueante.
    pub queue_capacity: usize,
}

impl Default for NdjsonAuditSinkConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_NDJSON_AUDIT_QUEUE_CAPACITY,
        }
    }
}

impl NdjsonAuditSinkConfig {
    /// Cria uma configuração explícita com a capacidade de fila informada.
    #[must_use]
    pub const fn new(queue_capacity: usize) -> Self {
        Self { queue_capacity }
    }

    /// Valida invariantes fail-closed da configuração antes de inicializar o sink.
    pub fn validate(&self) -> Result<(), NdjsonAuditSinkError> {
        if self.queue_capacity == 0 {
            return Err(NdjsonAuditSinkError::InvalidConfig(
                "queue_capacity must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Erros fail-closed emitidos pela interface de escrita do `NdjsonCorrelatedAuditSink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NdjsonAuditSinkError {
    /// Configuração inválida rejeitada antes da abertura do sink.
    InvalidConfig(String),
    /// Sink explicitamente indisponível (falha injetada ou estado degradado).
    Unavailable,
    /// Fila limitada do actor de escrita atingiu sua capacidade máxima (backpressure fail-closed).
    QueueFull { capacity: usize },
    /// Actor de escrita dedicado foi encerrado e não aceita novos registros.
    ActorClosed,
}

impl std::fmt::Display for NdjsonAuditSinkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(reason) => {
                write!(
                    f,
                    "FAIL_CLOSED: invalid correlated audit sink config: {reason}"
                )
            }
            Self::Unavailable => write!(f, "FAIL_CLOSED: correlated audit sink unavailable"),
            Self::QueueFull { capacity } => write!(
                f,
                "FAIL_CLOSED: correlated audit sink write queue full (capacity={capacity})"
            ),
            Self::ActorClosed => {
                write!(f, "FAIL_CLOSED: correlated audit sink writer actor closed")
            }
        }
    }
}

impl std::error::Error for NdjsonAuditSinkError {}

struct AuditWriteCommand {
    line_bytes: Vec<u8>,
    reply: oneshot::Sender<Result<(), String>>,
}

/// Durable append-only NDJSON sink for signed [`CorrelatedAuditRecord`]s with `sync_data` durability.
///
/// Toda escrita e sincronização (`write_all`, `flush`, `sync_data`) é executada em um actor
/// dedicado em thread bloqueante do SO mantendo o descritor `File` aberto, com fila limitada
/// (`mpsc::channel`) e confirmação de durabilidade fail-closed via `oneshot`.
pub struct NdjsonCorrelatedAuditSink {
    path: PathBuf,
    config: NdjsonAuditSinkConfig,
    tx: RwLock<Option<mpsc::Sender<AuditWriteCommand>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    unavailable: AtomicBool,
}

impl NdjsonCorrelatedAuditSink {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        Self::open_with_config(path, NdjsonAuditSinkConfig::default())
    }

    /// Abre o sink durável NDJSON com limite explícito de flushes/enfileiramentos concorrentes
    /// (`max_concurrent_flushes`), delegando para o actor dedicado com fila limitada.
    ///
    /// Falha fechado caso `max_concurrent_flushes == 0`.
    pub fn open_with_max_concurrent_flushes(
        path: PathBuf,
        max_concurrent_flushes: usize,
    ) -> Result<Self, String> {
        if max_concurrent_flushes == 0 {
            return Err("FAIL_CLOSED: max_concurrent_flushes must be > 0".into());
        }
        Self::open_with_config(path, NdjsonAuditSinkConfig::new(max_concurrent_flushes))
    }

    /// Abre o sink NDJSON aplicando validação fail-closed sobre [`NdjsonAuditSinkConfig`]
    /// e inicializando o actor de escrita dedicado com o descritor `File` reutilizado.
    pub fn open_with_config(path: PathBuf, config: NdjsonAuditSinkConfig) -> Result<Self, String> {
        config.validate().map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create correlated audit dir: {e}"))?;
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                format!(
                    "failed to open correlated audit sink {}: {e}",
                    path.display()
                )
            })?;
        let (tx, mut rx) = mpsc::channel::<AuditWriteCommand>(config.queue_capacity);
        let handle = std::thread::Builder::new()
            .name("arkhe-ndjson-audit-writer".to_string())
            .spawn(move || {
                while let Some(cmd) = rx.blocking_recv() {
                    let result = file
                        .write_all(&cmd.line_bytes)
                        .map_err(|e| format!("failed to write correlated audit record: {e}"))
                        .and_then(|()| {
                            file.flush().map_err(|e| {
                                format!("failed to flush correlated audit record: {e}")
                            })
                        })
                        .and_then(|()| {
                            file.sync_data()
                                .map_err(|e| format!("failed to sync correlated audit record: {e}"))
                        });
                    let _ = cmd.reply.send(result);
                }
            })
            .map_err(|e| {
                format!("FAIL_CLOSED: failed to spawn correlated audit writer thread: {e}")
            })?;
        Ok(Self {
            path,
            config,
            tx: RwLock::new(Some(tx)),
            join_handle: Mutex::new(Some(handle)),
            unavailable: AtomicBool::new(false),
        })
    }

    /// Encerra cooperativamente o canal de escrita, drena registros já enfileirados e
    /// aguarda o término da thread do actor sem bloquear o runtime Tokio.
    pub async fn shutdown(&self) {
        {
            let mut guard = self.tx.write().unwrap_or_else(|e| e.into_inner());
            guard.take();
        }
        let handle = {
            let mut guard = self.join_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = h.join();
            })
            .await;
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Retorna a configuração ativa do sink NDJSON.
    #[must_use]
    pub fn config(&self) -> &NdjsonAuditSinkConfig {
        &self.config
    }

    /// Retorna o limite máximo de flushes/enfileiramentos concorrentes configurado para o sink.
    #[must_use]
    pub fn max_concurrent_flushes(&self) -> usize {
        self.config.queue_capacity
    }

    /// Injects a fail-closed persistence fault for testing.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }

    /// Reads all persisted correlated audit records from disk.
    pub fn read_all(&self) -> Result<Vec<CorrelatedAuditRecord>, String> {
        read_correlated_audit_log(&self.path)
    }

    /// Recovers the last logical clock and BLAKE3 canonical digest for `instance_id`
    /// after verifying every persisted record for `instance_id` against `expected_key`
    /// so restarts preserve strict `prev_hash` chaining across process lifetimes.
    pub fn resume_chain_state(
        &self,
        instance_id: &str,
        expected_key: &VerifyingKey,
    ) -> Result<(u64, [u8; 32]), String> {
        let records = self.read_all().map_err(|e| {
            if e.starts_with("FAIL_CLOSED:") {
                e
            } else {
                format!("FAIL_CLOSED: {e}")
            }
        })?;
        let mut last_clock = 0u64;
        let mut last_hash = [0u8; 32];
        for (idx, rec) in records.iter().enumerate() {
            if rec.instance_id == instance_id {
                let digest = verify_correlated_audit_record(rec, expected_key).map_err(|e| {
                    format!(
                        "FAIL_CLOSED: correlated audit log line {} for instance '{}' failed cryptographic verification: {e}",
                        idx + 1,
                        instance_id
                    )
                })?;
                if rec.logical_clock <= last_clock {
                    return Err(format!(
                        "FAIL_CLOSED: correlated audit log line {} for instance '{}' has non-monotonic logical_clock {} (previous {})",
                        idx + 1,
                        instance_id,
                        rec.logical_clock,
                        last_clock
                    ));
                }
                if rec.prev_hash.as_slice() != last_hash.as_slice() {
                    return Err(format!(
                        "FAIL_CLOSED: correlated audit log line {} for instance '{}' has broken BLAKE3 prev_hash chain",
                        idx + 1,
                        instance_id
                    ));
                }
                last_clock = rec.logical_clock;
                last_hash = digest;
            }
        }
        Ok((last_clock, last_hash))
    }
}

impl Drop for NdjsonCorrelatedAuditSink {
    fn drop(&mut self) {
        {
            let mut guard = self.tx.write().unwrap_or_else(|e| e.into_inner());
            guard.take();
        }
        let handle = {
            let mut guard = self.join_handle.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(h) = handle {
            if h.thread().id() != std::thread::current().id() {
                let _ = h.join();
            }
        }
    }
}

#[async_trait]
impl CorrelatedAuditSink for NdjsonCorrelatedAuditSink {
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err(NdjsonAuditSinkError::Unavailable.to_string());
        }
        let persisted = PersistedCorrelatedAuditLine::from_proto(&record);
        let mut line = serde_json::to_string(&persisted)
            .map_err(|e| format!("failed to serialize CorrelatedAuditRecord: {e}"))?;
        line.push('\n');

        let sender = {
            let guard = self.tx.read().unwrap_or_else(|e| e.into_inner());
            guard
                .clone()
                .ok_or_else(|| NdjsonAuditSinkError::ActorClosed.to_string())?
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        match sender.try_send(AuditWriteCommand {
            line_bytes: line.into_bytes(),
            reply: reply_tx,
        }) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                return Err(NdjsonAuditSinkError::QueueFull {
                    capacity: self.config.queue_capacity,
                }
                .to_string());
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(NdjsonAuditSinkError::ActorClosed.to_string());
            }
        }
        match reply_rx.await {
            Ok(result) => result,
            Err(_) => Err(NdjsonAuditSinkError::ActorClosed.to_string()),
        }
    }
}

/// Reads all [`CorrelatedAuditRecord`]s from an append-only NDJSON audit log.
pub fn read_correlated_audit_log(path: &Path) -> Result<Vec<CorrelatedAuditRecord>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for (idx, line) in reader.lines().enumerate() {
        let raw = line.map_err(|e| format!("I/O error at line {}: {e}", idx + 1))?;
        if raw.trim().is_empty() {
            continue;
        }
        let parsed: PersistedCorrelatedAuditLine = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON at line {}: {e}", idx + 1))?;
        records.push(parsed.to_proto()?);
    }
    Ok(records)
}

/// Offline verifier over a shared multi-instance correlated audit NDJSON log.
///
/// Verifies every record's BLAKE3 canonical digest, Ed25519 signature against `trusted_keys`
/// (indexed by `instance_id`), and per-instance `prev_hash` chaining.
pub fn verify_correlated_audit_log(
    path: &Path,
    trusted_keys: &HashMap<String, VerifyingKey>,
) -> Result<Vec<CorrelatedAuditRecord>, String> {
    let records = read_correlated_audit_log(path)?;
    if records.is_empty() {
        return Err("correlated audit log is empty".into());
    }
    let mut last_hash_by_instance: HashMap<String, [u8; 32]> = HashMap::new();
    for (idx, rec) in records.iter().enumerate() {
        let vk = trusted_keys.get(&rec.instance_id).ok_or_else(|| {
            format!(
                "line {}: untrusted instance_id '{}'",
                idx + 1,
                rec.instance_id
            )
        })?;
        let digest = verify_correlated_audit_record(rec, vk)
            .map_err(|e| format!("line {}: {e}", idx + 1))?;
        if rec.error_code.is_empty() {
            if let Some(att) = rec.acal_attestation.as_ref() {
                validate_acal_tau_discipline(att).map_err(|e| format!("line {}: {e}", idx + 1))?;
            }
        }
        let expected_prev = last_hash_by_instance
            .get(&rec.instance_id)
            .copied()
            .unwrap_or([0u8; 32]);
        if rec.prev_hash.as_slice() != expected_prev.as_slice() {
            return Err(format!(
                "line {}: broken BLAKE3 prev_hash chain for instance '{}'",
                idx + 1,
                rec.instance_id
            ));
        }
        last_hash_by_instance.insert(rec.instance_id.clone(), digest);
    }
    Ok(records)
}

/// In-memory append-only correlated audit sink (default fallback when no file path is configured).
#[derive(Default)]
pub struct InMemoryCorrelatedAuditSink {
    records: Mutex<Vec<CorrelatedAuditRecord>>,
    unavailable: AtomicBool,
}

impl InMemoryCorrelatedAuditSink {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<CorrelatedAuditRecord> {
        self.records.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl CorrelatedAuditSink for InMemoryCorrelatedAuditSink {
    async fn append_record(&self, record: CorrelatedAuditRecord) -> Result<(), String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: correlated audit sink unavailable".into());
        }
        let mut guard = self
            .records
            .lock()
            .map_err(|_| "FAIL_CLOSED: correlated audit sink lock poisoned".to_string())?;
        guard.push(record);
        Ok(())
    }
}

#[derive(Default)]
struct AggregatorState {
    aggregate_risk_e6: u64,
    aggregate_resource_e6: u64,
    aggregate_blast_radius_bps: u32,
    max_observed_clock: u64,
    last_clock_by_instance: HashMap<String, u64>,
    contributing_instances: BTreeSet<String>,
    tracked_order: VecDeque<String>,
}

fn collect_contributing_with_candidate(
    existing: &BTreeSet<String>,
    candidate: &str,
) -> Vec<String> {
    let mut out = Vec::with_capacity(existing.len() + usize::from(!existing.contains(candidate)));
    let mut inserted = false;
    for id in existing {
        if !inserted && candidate < id.as_str() {
            out.push(candidate.to_owned());
            inserted = true;
        } else if id.as_str() == candidate {
            inserted = true;
        }
        out.push(id.clone());
    }
    if !inserted {
        out.push(candidate.to_owned());
    }
    out
}

/// Fail-closed multi-instance emergent effect aggregator shared across fleet coordinators.
pub struct FleetEmergentEffectAggregator {
    budget: EmergentPolicyBudget,
    state: Mutex<AggregatorState>,
    unavailable: AtomicBool,
}

impl FleetEmergentEffectAggregator {
    #[must_use]
    pub fn new(mut budget: EmergentPolicyBudget) -> Self {
        budget.max_tracked_instances = budget.max_tracked_instances.max(1);
        Self {
            budget,
            state: Mutex::new(AggregatorState::default()),
            unavailable: AtomicBool::new(false),
        }
    }

    /// Injects a fail-closed unavailability fault for testing.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.unavailable.store(unavailable, Ordering::Release);
    }
}

#[async_trait]
impl EmergentEffectAggregator for FleetEmergentEffectAggregator {
    async fn evaluate_and_reserve(
        &self,
        effect: EffectVector,
    ) -> Result<EmergentInvariantVerdict, String> {
        if self.unavailable.load(Ordering::Acquire) {
            return Err("FAIL_CLOSED: emergent effect aggregator unavailable".into());
        }
        if effect.instance_id.trim().is_empty() || effect.region_id.trim().is_empty() {
            return Err("FAIL_CLOSED: effect vector missing instance_id or region_id".into());
        }

        let mut st = self
            .state
            .lock()
            .map_err(|_| "FAIL_CLOSED: emergent aggregator lock poisoned".to_string())?;

        // Fail-closed logical clock monotonicity & skew check.
        if let Some(&prev_clock) = st.last_clock_by_instance.get(&effect.instance_id) {
            if effect.logical_clock <= prev_clock {
                return Err(format!(
                    "FAIL_CLOSED: non-monotonic logical_clock for instance '{}' ({} <= {})",
                    effect.instance_id, effect.logical_clock, prev_clock
                ));
            }
        }
        if st.max_observed_clock > effect.logical_clock
            && st.max_observed_clock - effect.logical_clock > self.budget.max_clock_skew
        {
            return Err(format!(
                "FAIL_CLOSED: logical clock skew exceeded ({} vs max {})",
                effect.logical_clock, st.max_observed_clock
            ));
        }

        let next_risk = st.aggregate_risk_e6.saturating_add(effect.risk_cost_e6);
        let next_resource = st
            .aggregate_resource_e6
            .saturating_add(effect.resource_delta_e6);
        let next_blast = st
            .aggregate_blast_radius_bps
            .saturating_add(effect.blast_radius_bps);

        if next_risk > self.budget.max_risk_e6
            || next_resource > self.budget.max_resource_e6
            || next_blast > self.budget.max_blast_radius_bps
        {
            let contributing_instances = collect_contributing_with_candidate(
                &st.contributing_instances,
                &effect.instance_id,
            );
            return Ok(EmergentInvariantVerdict {
                allowed: false,
                reason: format!(
                    "emergent budget exceeded: risk={next_risk}/{}, resource={next_resource}/{}, blast_bps={next_blast}/{}",
                    self.budget.max_risk_e6,
                    self.budget.max_resource_e6,
                    self.budget.max_blast_radius_bps,
                ),
                aggregate_risk_e6: next_risk,
                risk_budget_e6: self.budget.max_risk_e6,
                aggregate_resource_e6: next_resource,
                resource_budget_e6: self.budget.max_resource_e6,
                aggregate_blast_radius_bps: next_blast,
                blast_radius_budget_bps: self.budget.max_blast_radius_bps,
                contributing_instances,
            });
        }

        st.aggregate_risk_e6 = next_risk;
        st.aggregate_resource_e6 = next_resource;
        st.aggregate_blast_radius_bps = next_blast;
        st.max_observed_clock = st.max_observed_clock.max(effect.logical_clock);
        if !st.last_clock_by_instance.contains_key(&effect.instance_id) {
            while st.contributing_instances.len() >= self.budget.max_tracked_instances {
                if let Some(evicted) = st.tracked_order.pop_front() {
                    st.contributing_instances.remove(&evicted);
                    st.last_clock_by_instance.remove(&evicted);
                } else {
                    break;
                }
            }
            st.contributing_instances.insert(effect.instance_id.clone());
            st.tracked_order.push_back(effect.instance_id.clone());
        }
        st.last_clock_by_instance
            .insert(effect.instance_id, effect.logical_clock);
        let contributing_instances = st.contributing_instances.iter().cloned().collect();

        Ok(EmergentInvariantVerdict {
            allowed: true,
            reason: "OK".into(),
            aggregate_risk_e6: next_risk,
            risk_budget_e6: self.budget.max_risk_e6,
            aggregate_resource_e6: next_resource,
            resource_budget_e6: self.budget.max_resource_e6,
            aggregate_blast_radius_bps: next_blast,
            blast_radius_budget_bps: self.budget.max_blast_radius_bps,
            contributing_instances,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::FederationCoordinator;
    use crate::federation_config::{FederationConfig, RegionalHubEndpoint};
    use crate::federation_wal::SeamS7AuthorityWalRecord;
    use arkhe_federation_proto::{
        sign_correlated_audit_record, MtlsMaterials, WorkloadIdentityBinding, PROTOCOL_VERSION,
    };
    use ed25519_dalek::SigningKey;
    use std::io::Write;
    use std::time::Duration;

    fn signed_record(
        instance_id: &str,
        logical_clock: u64,
        prev_hash: Vec<u8>,
        stage: &str,
        key: &SigningKey,
    ) -> CorrelatedAuditRecord {
        let mut rec = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.to_string(),
            instance_id: instance_id.to_string(),
            region_id: "us-east-1".to_string(),
            correlation_id: format!("corr-{logical_clock}"),
            logical_clock,
            source_component: "federation-coordinator".to_string(),
            stage: stage.to_string(),
            intent_digest: vec![1u8; 32],
            error_code: String::new(),
            payload_digest: vec![2u8; 32],
            prev_hash,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: None,
        };
        sign_correlated_audit_record(&mut rec, key);
        rec
    }

    fn build_production_config(
        instance_id: &str,
        signing_key: &SigningKey,
        audit_path: PathBuf,
    ) -> FederationConfig {
        let workload = WorkloadIdentityBinding {
            workload_id: format!("arkhe-runtime:{instance_id}"),
            binary_sha256: vec![0x42; 32],
            trusted_base_manifest_digest: vec![0x24; 32],
            compiler_version: "rustc 1.85.0 (verified)".into(),
        };
        let hub_key = SigningKey::from_bytes(&[77u8; 32]).verifying_key();
        FederationConfig {
            instance_id: instance_id.to_string(),
            region_id: "us-east-1".to_string(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-1".into(),
                region_id: "us-east-1".into(),
                cognition_url: "https://127.0.0.1:50051".into(),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: hub_key,
                verifier_url: "https://127.0.0.1:50052".into(),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: hub_key,
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: hub_key,
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![signing_key.verifying_key()],
            gateway_verifying_key: hub_key,
            runtime_signing_key: signing_key.clone(),
            mtls: MtlsMaterials {
                ca_cert_pem: b"dummy-ca".to_vec(),
                cert_pem: b"dummy-cert".to_vec(),
                key_pem: b"dummy-key".to_vec(),
            },
            tenant_id: "tenant-test".into(),
            rpc_timeout: Duration::from_secs(5),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: Vec::new(),
            correlated_audit_path: Some(audit_path),
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: 500,
            local_workload_identity: Some(workload.clone()),
            trusted_workloads: vec![workload],
            durability_profile: None,
        }
    }

    #[tokio::test]
    async fn federation_coordinator_resume_chain_state_rejects_forged_audit_record_and_unknown_fields_fail_closed(
    ) {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-runtime-resume-hardening-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let instance_id = "runtime-resume-hardening";
        let signing_key = SigningKey::from_bytes(&[31u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[32u8; 32]);
        let vk = signing_key.verifying_key();

        // 1. Cadeia íntegra retoma corretamente tanto via resume_chain_state quanto via try_new_production.
        let valid_path = tmp_dir.join("valid.ndjson");
        let rec1 = signed_record(instance_id, 1, vec![0u8; 32], "stage_1", &signing_key);
        let rec2 = signed_record(
            instance_id,
            2,
            rec1.canonical_digest.clone(),
            "stage_2",
            &signing_key,
        );
        {
            let sink = NdjsonCorrelatedAuditSink::open(valid_path.clone()).unwrap();
            sink.append_record(rec1.clone()).await.unwrap();
            sink.append_record(rec2.clone()).await.unwrap();
            let (clock, hash) = sink.resume_chain_state(instance_id, &vk).unwrap();
            assert_eq!(clock, 2);
            assert_eq!(hash.as_slice(), rec2.canonical_digest.as_slice());
            sink.shutdown().await;
        }
        let valid_cfg = build_production_config(instance_id, &signing_key, valid_path.clone());
        assert!(
            FederationCoordinator::try_new_production(valid_cfg, None).is_ok(),
            "try_new_production deve aceitar histórico íntegro assinado pela instância"
        );

        // 2. Campo desconhecido na linha NDJSON -> rejeição fail-closed em resume_chain_state e try_new_production.
        let unknown_path = tmp_dir.join("unknown_field.ndjson");
        let first_line = std::fs::read_to_string(&valid_path)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_string();
        let with_unknown = format!(
            "{},\"unexpected_extra\":123}}",
            first_line.trim_end_matches('}')
        );
        std::fs::write(&unknown_path, format!("{with_unknown}\n")).unwrap();
        {
            let sink = NdjsonCorrelatedAuditSink::open(unknown_path.clone()).unwrap();
            let err = sink.resume_chain_state(instance_id, &vk).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "campo desconhecido deve falhar fechado com FAIL_CLOSED:, obtido: {err}"
            );
            sink.shutdown().await;
        }
        let unknown_cfg = build_production_config(instance_id, &signing_key, unknown_path);
        assert!(
            FederationCoordinator::try_new_production(unknown_cfg, None).is_err(),
            "try_new_production deve falhar fechado para campo desconhecido no histórico NDJSON"
        );

        // 3. Chave duplicada -> rejeição fail-closed.
        let dup_path = tmp_dir.join("duplicate_key.ndjson");
        let with_dup = format!(
            "{},\"stage\":\"tampered\"}}",
            first_line.trim_end_matches('}')
        );
        std::fs::write(&dup_path, format!("{with_dup}\n")).unwrap();
        {
            let sink = NdjsonCorrelatedAuditSink::open(dup_path.clone()).unwrap();
            let err = sink.resume_chain_state(instance_id, &vk).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "chave duplicada deve falhar fechado com FAIL_CLOSED:, obtido: {err}"
            );
            sink.shutdown().await;
        }

        // 4. Registro forjado (assinatura Ed25519 inválida / chave errada) -> rejeição fail-closed.
        let forged_path = tmp_dir.join("forged_sig.ndjson");
        std::fs::copy(&valid_path, &forged_path).unwrap();
        let forged = signed_record(
            instance_id,
            3,
            rec2.canonical_digest.clone(),
            "forged",
            &rogue_key,
        );
        {
            let mut f = OpenOptions::new().append(true).open(&forged_path).unwrap();
            writeln!(
                f,
                "{}",
                serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&forged)).unwrap()
            )
            .unwrap();
        }
        {
            let sink = NdjsonCorrelatedAuditSink::open(forged_path.clone()).unwrap();
            let err = sink.resume_chain_state(instance_id, &vk).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "assinatura forjada deve falhar fechado com FAIL_CLOSED:, obtido: {err}"
            );
            sink.shutdown().await;
        }
        let forged_cfg = build_production_config(instance_id, &signing_key, forged_path);
        assert!(
            FederationCoordinator::try_new_production(forged_cfg, None).is_err(),
            "try_new_production deve falhar fechado para registro com assinatura Ed25519 forjada"
        );

        // 5. Cadeia prev_hash quebrada -> rejeição fail-closed.
        let broken_prev_path = tmp_dir.join("broken_prev.ndjson");
        std::fs::copy(&valid_path, &broken_prev_path).unwrap();
        let broken_prev =
            signed_record(instance_id, 3, vec![0xEE; 32], "broken_prev", &signing_key);
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&broken_prev_path)
                .unwrap();
            writeln!(
                f,
                "{}",
                serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&broken_prev))
                    .unwrap()
            )
            .unwrap();
        }
        {
            let sink = NdjsonCorrelatedAuditSink::open(broken_prev_path.clone()).unwrap();
            let err = sink.resume_chain_state(instance_id, &vk).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "prev_hash quebrado deve falhar fechado com FAIL_CLOSED:, obtido: {err}"
            );
            sink.shutdown().await;
        }

        // 6. logical_clock não monotônico -> rejeição fail-closed.
        let non_mono_path = tmp_dir.join("non_monotonic.ndjson");
        std::fs::copy(&valid_path, &non_mono_path).unwrap();
        let non_mono = signed_record(
            instance_id,
            2,
            rec2.canonical_digest.clone(),
            "non_mono",
            &signing_key,
        );
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&non_mono_path)
                .unwrap();
            writeln!(
                f,
                "{}",
                serde_json::to_string(&PersistedCorrelatedAuditLine::from_proto(&non_mono))
                    .unwrap()
            )
            .unwrap();
        }
        {
            let sink = NdjsonCorrelatedAuditSink::open(non_mono_path).unwrap();
            let err = sink.resume_chain_state(instance_id, &vk).unwrap_err();
            assert!(
                err.contains("FAIL_CLOSED:"),
                "logical_clock não monotônico deve falhar fechado com FAIL_CLOSED:, obtido: {err}"
            );
            sink.shutdown().await;
        }

        // 7. Verifica #[serde(deny_unknown_fields)] também em PersistedAcalEpistemicAttestation e SeamS7AuthorityWalRecord.
        let bad_acal = r#"{"tau_label":"tau_observed","provenance":"p","ablation_integrity_ok":true,"calibration_error_e6":1,"extra":true}"#;
        assert!(serde_json::from_str::<PersistedAcalEpistemicAttestation>(bad_acal).is_err());
        let bad_wal = r#"{"kind":"revoked","token_id":"t1","revoked_at_unix":1,"tx_hash":"0x1","extra":true}"#;
        assert!(serde_json::from_str::<SeamS7AuthorityWalRecord>(bad_wal).is_err());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn evaluate_and_reserve_preserves_sorted_contributing_instances_without_mutating_on_reject(
    ) {
        let agg = FleetEmergentEffectAggregator::new(EmergentPolicyBudget {
            max_risk_e6: 100,
            max_resource_e6: 100,
            max_blast_radius_bps: 100,
            max_clock_skew: 10,
            ..EmergentPolicyBudget::default()
        });

        let make_effect = |instance_id: &str, logical_clock: u64, risk_cost_e6: u64| EffectVector {
            instance_id: instance_id.into(),
            region_id: "sa-east-1".into(),
            logical_clock,
            risk_cost_e6,
            resource_delta_e6: 10,
            blast_radius_bps: 10,
            ..EffectVector::default()
        };

        let v1 = agg
            .evaluate_and_reserve(make_effect("inst-c", 1, 30))
            .await
            .unwrap();
        assert!(v1.allowed);
        assert_eq!(v1.contributing_instances, vec!["inst-c"]);

        let v2 = agg
            .evaluate_and_reserve(make_effect("inst-a", 2, 30))
            .await
            .unwrap();
        assert!(v2.allowed);
        assert_eq!(v2.contributing_instances, vec!["inst-a", "inst-c"]);

        // Rejeição com instância intermediária ("inst-b"): ordenada e sem mutar estado interno.
        let rej_mid = agg
            .evaluate_and_reserve(make_effect("inst-b", 3, 50))
            .await
            .unwrap();
        assert!(!rej_mid.allowed);
        assert_eq!(
            rej_mid.contributing_instances,
            vec!["inst-a", "inst-b", "inst-c"]
        );

        // Rejeição com instância duplicada ("inst-a"): sem duplicata.
        let rej_dup = agg
            .evaluate_and_reserve(make_effect("inst-a", 3, 50))
            .await
            .unwrap();
        assert!(!rej_dup.allowed);
        assert_eq!(rej_dup.contributing_instances, vec!["inst-a", "inst-c"]);

        // Rejeição com instância no final ("inst-z"): inserida ao final e sem mutar estado interno.
        let rej_end = agg
            .evaluate_and_reserve(make_effect("inst-z", 3, 50))
            .await
            .unwrap();
        assert!(!rej_end.allowed);
        assert_eq!(
            rej_end.contributing_instances,
            vec!["inst-a", "inst-c", "inst-z"]
        );

        // Próxima reserva aceita confirma que "inst-b" e "inst-z" não vazaram no estado.
        let v3 = agg
            .evaluate_and_reserve(make_effect("inst-a", 3, 20))
            .await
            .unwrap();
        assert!(v3.allowed);
        assert_eq!(v3.contributing_instances, vec!["inst-a", "inst-c"]);
    }
}
