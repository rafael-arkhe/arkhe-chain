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

/// Limite padrão de janela (em segundos) para controle de escalações humanas (1 hora).
pub const DEFAULT_HUMAN_ESCALATION_WINDOW_SECS: u64 = 3_600;

/// Limite padrão de escalações humanas permitidas por janela antes de transitar para `HOLD`.
pub const DEFAULT_HUMAN_ESCALATION_MAX_PER_WINDOW: u32 = 10;

/// SLA padrão (em segundos) de revisão humana antes de transitar para `HOLD` fail-closed (15 min).
pub const DEFAULT_HUMAN_REVIEW_SLA_SECS: u64 = 900;

/// Orçamento de janela e SLA de revisão humana que protege emissões `AuthorityToken` / `E_EXEC`.
///
/// Quando a quantidade de escalações humanas na janela ativa excede `max_escalations_per_window`
/// ou qualquer escalação pendente ultrapassa `review_sla_secs`, o coordenador L10 deve transitar
/// em modo fail-closed para `HOLD` (`OodHoldState::OodHold`) e bloquear novas emissões.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanEscalationBudget {
    /// Duração da janela temporal de contagem de escalações humanas (em segundos, > 0).
    pub window_duration_secs: u64,
    /// Número máximo de escalações humanas permitidas na janela ativa (> 0).
    pub max_escalations_per_window: u32,
    /// SLA máximo (em segundos) para conclusão da revisão humana de escalações pendentes (> 0).
    pub review_sla_secs: u64,
}

impl Default for HumanEscalationBudget {
    fn default() -> Self {
        Self {
            window_duration_secs: DEFAULT_HUMAN_ESCALATION_WINDOW_SECS,
            max_escalations_per_window: DEFAULT_HUMAN_ESCALATION_MAX_PER_WINDOW,
            review_sla_secs: DEFAULT_HUMAN_REVIEW_SLA_SECS,
        }
    }
}

impl HumanEscalationBudget {
    /// Valida invariantes fail-closed do orçamento de escalação humana.
    pub fn validate(&self) -> Result<(), String> {
        if self.window_duration_secs == 0 {
            return Err("FAIL_CLOSED: window_duration_secs deve ser > 0".into());
        }
        if self.max_escalations_per_window == 0 {
            return Err("FAIL_CLOSED: max_escalations_per_window deve ser > 0".into());
        }
        if self.review_sla_secs == 0 {
            return Err("FAIL_CLOSED: review_sla_secs deve ser > 0".into());
        }
        Ok(())
    }

    /// Carrega limites de [`HumanEscalationBudget`] via variáveis de ambiente em modo fail-closed.
    pub fn from_env() -> Result<Self, String> {
        let mut budget = Self::default();
        if let Ok(raw) = std::env::var("ARKHE_HUMAN_ESCALATION_WINDOW_SECS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u64>().map_err(|e| {
                    format!(
                        "FAIL_CLOSED: valor inválido em ARKHE_HUMAN_ESCALATION_WINDOW_SECS: {e}"
                    )
                })?;
                if parsed == 0 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_HUMAN_ESCALATION_WINDOW_SECS deve ser > 0".into(),
                    );
                }
                budget.window_duration_secs = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_HUMAN_ESCALATION_MAX_PER_WINDOW") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u32>().map_err(|e| {
                    format!(
                        "FAIL_CLOSED: valor inválido em ARKHE_HUMAN_ESCALATION_MAX_PER_WINDOW: {e}"
                    )
                })?;
                if parsed == 0 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_HUMAN_ESCALATION_MAX_PER_WINDOW deve ser > 0".into(),
                    );
                }
                budget.max_escalations_per_window = parsed;
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_HUMAN_REVIEW_SLA_SECS") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let parsed = trimmed.parse::<u64>().map_err(|e| {
                    format!("FAIL_CLOSED: valor inválido em ARKHE_HUMAN_REVIEW_SLA_SECS: {e}")
                })?;
                if parsed == 0 {
                    return Err("FAIL_CLOSED: ARKHE_HUMAN_REVIEW_SLA_SECS deve ser > 0".into());
                }
                budget.review_sla_secs = parsed;
            }
        }
        budget.validate()?;
        Ok(budget)
    }
}

/// Estado discreto do controle de escalação humana no coordenador L10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HumanEscalationStatus {
    /// Dentro do orçamento de janela e do SLA de revisão humana.
    Nominal,
    /// Orçamento de janela ou SLA de revisão humana excedido — emissão `AuthorityToken` / `E_EXEC` bloqueada (`HOLD`).
    Hold,
}

/// Veredito determinístico da avaliação de orçamento de escalação humana.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanEscalationVerdict {
    /// `true` somente quando `status == HumanEscalationStatus::Nominal`.
    pub allowed: bool,
    /// Estado discreto resultante (`Nominal` ou `Hold`).
    pub status: HumanEscalationStatus,
    /// Motivo canônico da decisão (`"OK"` ou razão do bloqueio `HOLD`).
    pub reason: String,
    /// Quantidade de escalações registradas na janela ativa.
    pub escalations_in_window: u32,
    /// Limite máximo configurado de escalações na janela ativa.
    pub max_escalations_per_window: u32,
    /// Quantidade atual de escalações aguardando revisão humana.
    pub pending_escalations: usize,
    /// Idade (em segundos) da escalação pendente mais antiga.
    pub oldest_pending_age_secs: u64,
    /// SLA máximo configurado (em segundos) para revisão humana.
    pub review_sla_secs: u64,
}

/// Contrato fail-closed de controle de janela e SLA de revisão humana para o coordenador L10.
pub trait HumanEscalationController: Send + Sync {
    /// Retorna a configuração [`HumanEscalationBudget`] ativa.
    fn budget(&self) -> &HumanEscalationBudget;

    /// Registra uma nova escalação humana na janela ativa e retorna o veredito resultante.
    fn record_escalation(&self, escalation_id: &str, now_unix: i64) -> HumanEscalationVerdict;

    /// Marca uma escalação pendente como revisada/resolvida por operador humano.
    fn resolve_escalation(&self, escalation_id: &str) -> Result<bool, String>;

    /// Avalia em modo fail-closed se novas emissões `AuthorityToken` / `E_EXEC` podem prosseguir.
    fn evaluate_admission(&self, now_unix: i64) -> HumanEscalationVerdict;

    /// Libera explicitamente um `HOLD` travado somente quando janela e SLA estiverem saudáveis.
    fn release_hold(&self, now_unix: i64) -> Result<HumanEscalationVerdict, String>;
}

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
    /// Orçamento de escalações humanas na janela e SLA de revisão humana (`HOLD` fail-closed).
    pub human_escalation: HumanEscalationBudget,
}

impl Default for EmergentPolicyBudget {
    fn default() -> Self {
        Self {
            max_risk_e6: 1_000_000,
            max_resource_e6: 1_000_000,
            max_blast_radius_bps: 10_000,
            max_clock_skew: 64,
            human_escalation: HumanEscalationBudget::default(),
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
        budget.human_escalation = HumanEscalationBudget::from_env()?;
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
    /// so restarts preserve strict `prev_hash` chaining across process lifetimes.
    pub fn resume_chain_state(&self, instance_id: &str) -> Result<(u64, [u8; 32]), String> {
        let records = self.read_all()?;
        let mut last_clock = 0u64;
        let mut last_hash = [0u8; 32];
        for rec in records {
            if rec.instance_id == instance_id {
                last_clock = last_clock.max(rec.logical_clock);
                if rec.canonical_digest.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&rec.canonical_digest);
                    last_hash = arr;
                }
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
}

/// Fail-closed multi-instance emergent effect aggregator shared across fleet coordinators.
pub struct FleetEmergentEffectAggregator {
    budget: EmergentPolicyBudget,
    state: Mutex<AggregatorState>,
    unavailable: AtomicBool,
}

impl FleetEmergentEffectAggregator {
    #[must_use]
    pub fn new(budget: EmergentPolicyBudget) -> Self {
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

        let mut instances = st.contributing_instances.clone();
        instances.insert(effect.instance_id.clone());

        if next_risk > self.budget.max_risk_e6
            || next_resource > self.budget.max_resource_e6
            || next_blast > self.budget.max_blast_radius_bps
        {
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
                contributing_instances: instances.into_iter().collect(),
            });
        }

        st.aggregate_risk_e6 = next_risk;
        st.aggregate_resource_e6 = next_resource;
        st.aggregate_blast_radius_bps = next_blast;
        st.max_observed_clock = st.max_observed_clock.max(effect.logical_clock);
        st.last_clock_by_instance
            .insert(effect.instance_id, effect.logical_clock);
        st.contributing_instances = instances.clone();

        Ok(EmergentInvariantVerdict {
            allowed: true,
            reason: "OK".into(),
            aggregate_risk_e6: next_risk,
            risk_budget_e6: self.budget.max_risk_e6,
            aggregate_resource_e6: next_resource,
            resource_budget_e6: self.budget.max_resource_e6,
            aggregate_blast_radius_bps: next_blast,
            blast_radius_budget_bps: self.budget.max_blast_radius_bps,
            contributing_instances: instances.into_iter().collect(),
        })
    }
}

/// Tolerância máxima de regressão de relógio (em segundos) antes de falhar fechado em `HOLD`.
const MAX_HUMAN_ESCALATION_CLOCK_REGRESSION_SECS: i64 = 60;

#[derive(Default)]
struct HumanEscalationWindowState {
    window_events: VecDeque<i64>,
    pending: HashMap<String, i64>,
    last_observed_unix: Option<i64>,
    hold_latched: bool,
    hold_reason: Option<String>,
}

/// Controlador fail-closed de janela e SLA de revisão humana para o coordenador L10.
///
/// Estende o controle de orçamento por janela de `EmergentPolicyBudget`: quando o volume de
/// escalações humanas dentro da janela ativa excede `max_escalations_per_window` ou quando
/// qualquer escalação pendente ultrapassa `review_sla_secs`, trava o estado em `HOLD` e bloqueia
/// novas emissões de `AuthorityToken` / `E_EXEC`.
pub struct HumanEscalationWindowTracker {
    budget: HumanEscalationBudget,
    state: Mutex<HumanEscalationWindowState>,
}

impl HumanEscalationWindowTracker {
    /// Cria um novo controlador de orçamento de escalação humana.
    #[must_use]
    pub fn new(budget: HumanEscalationBudget) -> Self {
        Self {
            budget,
            state: Mutex::new(HumanEscalationWindowState::default()),
        }
    }

    fn build_hold_verdict(
        &self,
        reason: String,
        st: &HumanEscalationWindowState,
        now_unix: i64,
    ) -> HumanEscalationVerdict {
        let oldest_pending_age_secs = Self::oldest_pending_age_secs(&st.pending, now_unix);
        HumanEscalationVerdict {
            allowed: false,
            status: HumanEscalationStatus::Hold,
            reason,
            escalations_in_window: u32::try_from(st.window_events.len()).unwrap_or(u32::MAX),
            max_escalations_per_window: self.budget.max_escalations_per_window,
            pending_escalations: st.pending.len(),
            oldest_pending_age_secs,
            review_sla_secs: self.budget.review_sla_secs,
        }
    }

    fn evict_expired_window_events(&self, st: &mut HumanEscalationWindowState, now_unix: i64) {
        let window_secs = self.budget.window_duration_secs;
        while let Some(&oldest_ts) = st.window_events.front() {
            let age = now_unix.saturating_sub(oldest_ts);
            if age >= 0 && (age as u64) >= window_secs {
                st.window_events.pop_front();
            } else {
                break;
            }
        }
    }

    fn oldest_pending_age_secs(pending: &HashMap<String, i64>, now_unix: i64) -> u64 {
        pending
            .values()
            .map(|&created_at| now_unix.saturating_sub(created_at).max(0) as u64)
            .max()
            .unwrap_or(0)
    }

    fn evaluate_locked(
        &self,
        st: &mut HumanEscalationWindowState,
        now_unix: i64,
    ) -> HumanEscalationVerdict {
        if let Err(err) = self.budget.validate() {
            st.hold_latched = true;
            st.hold_reason = Some(format!("invalid_human_escalation_budget_config:{err}"));
            return self.build_hold_verdict(
                st.hold_reason
                    .clone()
                    .unwrap_or_else(|| "invalid_human_escalation_budget_config".into()),
                st,
                now_unix,
            );
        }
        if now_unix < 0 {
            st.hold_latched = true;
            st.hold_reason = Some(format!("negative_unix_timestamp:{now_unix}"));
            return self.build_hold_verdict(
                st.hold_reason
                    .clone()
                    .unwrap_or_else(|| "negative_unix_timestamp".into()),
                st,
                now_unix,
            );
        }
        if let Some(last) = st.last_observed_unix {
            if last.saturating_sub(now_unix) > MAX_HUMAN_ESCALATION_CLOCK_REGRESSION_SECS {
                st.hold_latched = true;
                st.hold_reason = Some(format!(
                    "human_escalation_clock_regression:now={now_unix}<last={last}"
                ));
                return self.build_hold_verdict(
                    st.hold_reason
                        .clone()
                        .unwrap_or_else(|| "human_escalation_clock_regression".into()),
                    st,
                    now_unix,
                );
            }
        }
        st.last_observed_unix = Some(
            st.last_observed_unix
                .map_or(now_unix, |last| last.max(now_unix)),
        );
        self.evict_expired_window_events(st, now_unix);

        let escalations_in_window = u32::try_from(st.window_events.len()).unwrap_or(u32::MAX);
        let oldest_pending_age_secs = Self::oldest_pending_age_secs(&st.pending, now_unix);

        if !st.pending.is_empty() && oldest_pending_age_secs > self.budget.review_sla_secs {
            let reason = format!(
                "human_review_sla_exceeded:oldest_age_s={oldest_pending_age_secs}>sla_s={}",
                self.budget.review_sla_secs
            );
            st.hold_latched = true;
            st.hold_reason = Some(reason.clone());
            return self.build_hold_verdict(reason, st, now_unix);
        }

        if escalations_in_window > self.budget.max_escalations_per_window {
            let reason = format!(
                "human_escalation_window_budget_exceeded:count={escalations_in_window}>max={}",
                self.budget.max_escalations_per_window
            );
            st.hold_latched = true;
            st.hold_reason = Some(reason.clone());
            return self.build_hold_verdict(reason, st, now_unix);
        }

        if st.hold_latched {
            let reason = st
                .hold_reason
                .clone()
                .unwrap_or_else(|| "human_escalation_hold_latched".into());
            return self.build_hold_verdict(reason, st, now_unix);
        }

        HumanEscalationVerdict {
            allowed: true,
            status: HumanEscalationStatus::Nominal,
            reason: "OK".into(),
            escalations_in_window,
            max_escalations_per_window: self.budget.max_escalations_per_window,
            pending_escalations: st.pending.len(),
            oldest_pending_age_secs,
            review_sla_secs: self.budget.review_sla_secs,
        }
    }
}

impl HumanEscalationController for HumanEscalationWindowTracker {
    fn budget(&self) -> &HumanEscalationBudget {
        &self.budget
    }

    fn record_escalation(&self, escalation_id: &str, now_unix: i64) -> HumanEscalationVerdict {
        let Ok(mut st) = self.state.lock() else {
            return HumanEscalationVerdict {
                allowed: false,
                status: HumanEscalationStatus::Hold,
                reason: "FAIL_CLOSED: human escalation tracker lock poisoned".into(),
                escalations_in_window: 0,
                max_escalations_per_window: self.budget.max_escalations_per_window,
                pending_escalations: 0,
                oldest_pending_age_secs: 0,
                review_sla_secs: self.budget.review_sla_secs,
            };
        };

        let trimmed = escalation_id.trim();
        if trimmed.is_empty() {
            st.hold_latched = true;
            st.hold_reason = Some("invalid_escalation_id".into());
            return self.build_hold_verdict("invalid_escalation_id".into(), &st, now_unix);
        }

        if now_unix >= 0 {
            st.window_events.push_back(now_unix);
            // Preserva o timestamp original em duplicatas para impedir reset artificial do SLA.
            st.pending.entry(trimmed.to_owned()).or_insert(now_unix);
        }
        self.evaluate_locked(&mut st, now_unix)
    }

    fn resolve_escalation(&self, escalation_id: &str) -> Result<bool, String> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| "FAIL_CLOSED: human escalation tracker lock poisoned".to_string())?;
        Ok(st.pending.remove(escalation_id.trim()).is_some())
    }

    fn evaluate_admission(&self, now_unix: i64) -> HumanEscalationVerdict {
        let Ok(mut st) = self.state.lock() else {
            return HumanEscalationVerdict {
                allowed: false,
                status: HumanEscalationStatus::Hold,
                reason: "FAIL_CLOSED: human escalation tracker lock poisoned".into(),
                escalations_in_window: 0,
                max_escalations_per_window: self.budget.max_escalations_per_window,
                pending_escalations: 0,
                oldest_pending_age_secs: 0,
                review_sla_secs: self.budget.review_sla_secs,
            };
        };
        self.evaluate_locked(&mut st, now_unix)
    }

    fn release_hold(&self, now_unix: i64) -> Result<HumanEscalationVerdict, String> {
        let mut st = self
            .state
            .lock()
            .map_err(|_| "FAIL_CLOSED: human escalation tracker lock poisoned".to_string())?;
        self.budget.validate()?;
        if now_unix < 0 {
            return Err(format!("FAIL_CLOSED: negative_unix_timestamp:{now_unix}"));
        }
        self.evict_expired_window_events(&mut st, now_unix);
        let escalations_in_window = u32::try_from(st.window_events.len()).unwrap_or(u32::MAX);
        let oldest_pending_age_secs = Self::oldest_pending_age_secs(&st.pending, now_unix);
        if !st.pending.is_empty() && oldest_pending_age_secs > self.budget.review_sla_secs {
            return Err(format!(
                "FAIL_CLOSED: não é possível liberar HOLD com SLA de revisão humana excedido ({oldest_pending_age_secs}s > {}s)",
                self.budget.review_sla_secs
            ));
        }
        if escalations_in_window > self.budget.max_escalations_per_window {
            return Err(format!(
                "FAIL_CLOSED: não é possível liberar HOLD com orçamento de janela excedido ({escalations_in_window} > {})",
                self.budget.max_escalations_per_window
            ));
        }
        st.hold_latched = false;
        st.hold_reason = None;
        Ok(self.evaluate_locked(&mut st, now_unix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_escalation_window_budget_transitions_to_hold_and_recovers_after_window() {
        let tracker = HumanEscalationWindowTracker::new(HumanEscalationBudget {
            window_duration_secs: 100,
            max_escalations_per_window: 2,
            review_sla_secs: 60,
        });

        let v0 = tracker.evaluate_admission(1_000);
        assert!(v0.allowed);
        assert_eq!(v0.status, HumanEscalationStatus::Nominal);

        let v1 = tracker.record_escalation("esc-1", 1_010);
        assert!(v1.allowed);
        assert_eq!(v1.escalations_in_window, 1);

        let v2 = tracker.record_escalation("esc-2", 1_020);
        assert!(v2.allowed);
        assert_eq!(v2.escalations_in_window, 2);

        // 3ª escalação dentro da mesma janela estoura max_escalations_per_window=2 -> HOLD.
        let v3 = tracker.record_escalation("esc-3", 1_030);
        assert!(!v3.allowed);
        assert_eq!(v3.status, HumanEscalationStatus::Hold);
        assert!(v3
            .reason
            .contains("human_escalation_window_budget_exceeded"));

        // Resolver pendências sem esperar a janela não permite liberar HOLD antes do vencimento.
        assert!(tracker.resolve_escalation("esc-1").unwrap());
        assert!(tracker.resolve_escalation("esc-2").unwrap());
        assert!(tracker.resolve_escalation("esc-3").unwrap());
        assert!(tracker.release_hold(1_040).is_err());

        // Após a janela expirar, release_hold explícito restaura Nominal.
        let released = tracker.release_hold(1_200).unwrap();
        assert!(released.allowed);
        assert_eq!(released.status, HumanEscalationStatus::Nominal);
    }

    #[test]
    fn human_escalation_sla_breach_latches_hold_until_resolved_and_released() {
        let tracker = HumanEscalationWindowTracker::new(HumanEscalationBudget {
            window_duration_secs: 300,
            max_escalations_per_window: 5,
            review_sla_secs: 60,
        });

        let v1 = tracker.record_escalation("esc-sla-1", 1_000);
        assert!(v1.allowed);

        // Dentro do SLA (60s): continua Nominal.
        let within = tracker.evaluate_admission(1_060);
        assert!(within.allowed);

        // Acima do SLA (61s): transita para HOLD fail-closed.
        let breached = tracker.evaluate_admission(1_061);
        assert!(!breached.allowed);
        assert_eq!(breached.status, HumanEscalationStatus::Hold);
        assert!(breached.reason.contains("human_review_sla_exceeded"));
        assert_eq!(breached.oldest_pending_age_secs, 61);

        // Sem resolver a pendência, release_hold falha fechado.
        assert!(tracker.release_hold(1_062).is_err());

        // Após revisão humana e liberação explícita, retorna a Nominal.
        assert!(tracker.resolve_escalation("esc-sla-1").unwrap());
        let released = tracker.release_hold(1_065).unwrap();
        assert!(released.allowed);
        assert_eq!(released.status, HumanEscalationStatus::Nominal);
    }

    #[test]
    fn human_escalation_degenerate_config_and_clock_regression_fail_closed() {
        let bad = HumanEscalationWindowTracker::new(HumanEscalationBudget {
            window_duration_secs: 0,
            max_escalations_per_window: 2,
            review_sla_secs: 60,
        });
        let v_bad = bad.evaluate_admission(1_000);
        assert!(!v_bad.allowed);
        assert_eq!(v_bad.status, HumanEscalationStatus::Hold);

        let tracker = HumanEscalationWindowTracker::new(HumanEscalationBudget::default());
        assert!(tracker.evaluate_admission(2_000).allowed);
        let v_regress = tracker.evaluate_admission(1_900);
        assert!(!v_regress.allowed);
        assert_eq!(v_regress.status, HumanEscalationStatus::Hold);
        assert!(v_regress
            .reason
            .contains("human_escalation_clock_regression"));
    }
}
