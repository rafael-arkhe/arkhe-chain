//! Host-side `AsyncCapabilityExecutor` backed by `arkhe-exec-adapter` and direct
//! external provider clients.
//!
//! Security boundary:
//! - External provider credentials remain on the host runtime side and are never
//!   accepted from agent payloads.
//! - Cognitive modules never write directly to this executor or approve their own analysis.
//! - Every execution artifact is checked against deterministic `arkhe-exec-adapter`
//!   invariants and committed to the evidence store before invoking the configured
//!   external provider with an idempotency key derived from `WorkIntent::operation_id()`.
//! - Unconfigured providers fail closed.

pub use crate::federation_wal::{
    DurabilityBackend, DurabilityPolicy, DurabilityPolicyError, DurabilityProfile, FailureClass,
    ENV_DURABILITY_PROFILE, WAL_FSYNC_LOCAL_BACKEND,
};
use crate::{
    control_plane::{BrokerDispatchEnqueue, FencedDispatchJob},
    effect_ledger::{
        validate_effect_transition, EffectLedgerError, EffectLedgerState,
        EffectLedgerTransitionRecord,
    },
    readiness_barrier::{
        PostCrashReconciliationSource, DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED,
    },
};
use arkhe_core::{
    evidence::EvidenceCommitter,
    work::{WorkIntent, WorkIntentType},
    Digest32,
};
use arkhe_exec_adapter::{
    admit, invariants::NoDirectIdentifier, InvariantProfile, Registry, RunReport, TaskSpec,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{broker::AsyncCapabilityExecutor, classify, Classification};
pub use arkhe_wormgraph::retention::ERR_UNSAFE_RECLAIM_SEQ;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    io::{BufRead, BufReader, Cursor, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

/// Returns `true` for work intents that trigger governed external effects and
/// must be routed to the isolated broker daemon via `PgBrokerDispatchEnqueue`.
pub fn is_external_effect_intent(intent_type: &WorkIntentType) -> bool {
    classify(intent_type) == Classification::Protected
}

/// Outbound execution request sent to a configured external provider after
/// `arkhe_exec_adapter::admit` succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalProviderRequest {
    pub intent_digest: String,
    pub operation_id: String,
    /// Idempotency key strictly derived from `WorkIntent::operation_id().to_hex()`.
    pub idempotency_key: String,
    pub requested_by: String,
    pub intent_type: String,
    pub target: String,
    pub parameters_digest: String,
    pub analysis_digest: String,
    pub source_digest: String,
    pub output_digest: String,
    pub invariant_id: String,
    pub module_id: String,
}

/// Receipt returned by a configured external provider after executing an effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalProviderReceipt {
    pub provider_id: String,
    pub receipt_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default)]
    pub raw: Value,
}

/// External provider adapter invoked synchronously by [`ExecAdapterCapabilityExecutor`]
/// after deterministic `arkhe-exec-adapter` admission succeeds.
#[async_trait]
pub trait ExternalProviderClient: Send + Sync {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String>;
}

/// Separador de domínio criptográfico para o digest `SHA-256` de recibos do provedor no outbox.
pub const EXEC_DISPATCH_RECEIPT_DIGEST_DOMAIN: &[u8] = b"ARKHE:EXEC_DISPATCH:RECEIPT:v1\0";

/// Deriva a chave de idempotência determinística (64 caracteres hexadecimais minúsculos)
/// diretamente de [`WorkIntent::operation_id()`].
pub fn deterministic_idempotency_key(intent: &WorkIntent) -> String {
    intent.operation_id().to_hex()
}

/// Calcula o digest `SHA-256` determinístico (64 hex minúsculos) de um
/// [`ExternalProviderReceipt`] para ancoragem no registro de transição `Commit`
/// do Effect Ledger.
pub fn compute_provider_receipt_digest(
    receipt: &ExternalProviderReceipt,
) -> Result<String, EffectLedgerError> {
    let encoded =
        serde_json::to_vec(receipt).map_err(|e| EffectLedgerError::InvalidJson(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(EXEC_DISPATCH_RECEIPT_DIGEST_DOMAIN);
    hasher.update(&encoded);
    Ok(hex::encode(hasher.finalize()))
}

/// Registro persistido no outbox durável de despacho direto, ancorado ao ciclo de vida
/// canônico [`EffectLedgerState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchOutboxEntry {
    /// Chave de idempotência determinística derivada de `WorkIntent::operation_id().to_hex()`.
    pub idempotency_key: String,
    /// Estado canônico atual da operação no Effect Ledger.
    pub state: EffectLedgerState,
    /// Contador monotônico (`>= 1`) incrementado a cada transição validada.
    pub fence: u64,
    /// Requisição externa vinculada à operação para auditoria e detecção de conflito.
    pub request: ExternalProviderRequest,
    /// Digest `SHA-256` (64 hex minúsculos) do recibo confirmado quando `state == Commit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_digest: Option<String>,
    /// Recibo retornado pelo provedor externo quando `state == Commit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ExternalProviderReceipt>,
    /// Motivo operacional quando `state == RECONCILIATION_REQUIRED` ou `Compensate`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Histórico auditável de transições canônicas validadas pelo contrato do Effect Ledger.
    #[serde(default)]
    pub transitions: Vec<EffectLedgerTransitionRecord>,
}

/// Resultado da tentativa de reserva/início (`Prepare -> Execute`) no [`DurableDispatchOutbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboxReserveOutcome {
    /// Transição `Prepare -> Execute` persistida com sucesso; o chamador pode disparar o HTTP.
    ExecuteAcquired(DispatchOutboxEntry),
    /// A operação já foi confirmada em `Commit`; retorna o registro existente sem reenviar HTTP.
    AlreadyCommitted(DispatchOutboxEntry),
}

/// Erros fail-closed do contrato [`DurableDispatchOutbox`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchOutboxError {
    #[error("FAIL_CLOSED: violação do contrato do Effect Ledger no outbox: {0}")]
    Ledger(#[from] EffectLedgerError),
    #[error("FAIL_CLOSED: operação {idempotency_key} bloqueada em {state} ({DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED}); reenvio duplicado proibido sem reconciliação: {reason}")]
    ReconciliationRequired {
        idempotency_key: String,
        state: EffectLedgerState,
        reason: String,
    },
    #[error("FAIL_CLOSED: operação {idempotency_key} já compensada ({reason}); reenvio duplicado proibido")]
    Compensated {
        idempotency_key: String,
        reason: String,
    },
    #[error("FAIL_CLOSED: conflito de payload para idempotency_key={idempotency_key} (intent_digest esperado {expected}, recebido {actual})")]
    ConflictingRequest {
        idempotency_key: String,
        expected: String,
        actual: String,
    },
    #[error("FAIL_CLOSED: entrada ausente no outbox durável para idempotency_key={0}")]
    NotFound(String),
    #[error("FAIL_CLOSED: erro de persistência no outbox durável: {0}")]
    Storage(String),
    #[error("{0}")]
    UnsafeWalTruncation(String),
}

/// Contrato de outbox durável para o despacho HTTP direto em [`ExecAdapterCapabilityExecutor`].
///
/// Reutiliza estritamente os estados canônicos [`EffectLedgerState`] e a chave de idempotência
/// determinística derivada de [`WorkIntent::operation_id()`]:
/// - `Prepare -> Execute` deve ser persistido antes da chamada HTTP ao provedor externo;
/// - `Execute -> Commit` registra o recibo confirmado e habilita replay idempotente;
/// - `Execute -> RECONCILIATION_REQUIRED` marca timeout ou erro ambíguo, bloqueando
///   qualquer reenvio duplicado até reconciliação explícita (`Commit` ou `Compensate`).
#[async_trait]
pub trait DurableDispatchOutbox: Send + Sync {
    /// Registra `Prepare -> Execute` de forma durável para `idempotency_key` antes da
    /// chamada HTTP.
    ///
    /// - Se a chave não existir: cria em `Prepare` e persiste a transição `Prepare -> Execute`.
    /// - Se já estiver em `Commit`: retorna [`OutboxReserveOutcome::AlreadyCommitted`].
    /// - Se já estiver em `Execute` ou `RECONCILIATION_REQUIRED`: falha fechado com
    ///   [`DispatchOutboxError::ReconciliationRequired`], impedindo reenvio duplicado.
    async fn begin_execute(
        &self,
        idempotency_key: &str,
        request: &ExternalProviderRequest,
    ) -> Result<OutboxReserveOutcome, DispatchOutboxError>;

    /// Transita `Execute -> Commit` (ou `RECONCILIATION_REQUIRED -> Commit` na reconciliação),
    /// persistindo o recibo confirmado e seu digest `SHA-256`.
    async fn mark_committed(
        &self,
        idempotency_key: &str,
        receipt: &ExternalProviderReceipt,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError>;

    /// Transita `Execute -> RECONCILIATION_REQUIRED` em caso de timeout ou erro ambíguo/incerto
    /// do provedor externo.
    async fn mark_reconciliation_required(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError>;

    /// Transita `Execute -> Compensate` ou `RECONCILIATION_REQUIRED -> Compensate` quando o
    /// despacho não chegou a ser enviado ou foi explicitamente compensado na reconciliação.
    async fn mark_compensated(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError>;

    /// Consulta o estado atual persistido para `idempotency_key`.
    async fn get_entry(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<DispatchOutboxEntry>, DispatchOutboxError>;

    /// Retorna o total de entradas pendentes em estados incertos (`Execute` ou
    /// `RECONCILIATION_REQUIRED`) para integração direta com a barreira `/readyz`.
    async fn pending_reconciliation_count(&self) -> Result<usize, DispatchOutboxError>;
}

fn validate_outbox_entry(
    key: &str,
    entry: &DispatchOutboxEntry,
) -> Result<(), DispatchOutboxError> {
    if entry.idempotency_key != key {
        return Err(DispatchOutboxError::Storage(format!(
            "chave do mapa ({key}) diverge de idempotency_key persistida ({})",
            entry.idempotency_key
        )));
    }
    if entry.request.idempotency_key != key {
        return Err(DispatchOutboxError::Storage(format!(
            "request.idempotency_key ({}) diverge de idempotency_key persistida ({key})",
            entry.request.idempotency_key
        )));
    }
    if entry.fence == 0 || entry.transitions.is_empty() {
        return Err(DispatchOutboxError::Storage(format!(
            "entrada {key} possui fence ou histórico de transições inválido"
        )));
    }
    let mut prev_fence = 0u64;
    for tr in &entry.transitions {
        tr.validate()?;
        if tr.operation_id != key {
            return Err(DispatchOutboxError::Storage(format!(
                "transição com operation_id={} diverge de {key}",
                tr.operation_id
            )));
        }
        if tr.fence <= prev_fence {
            return Err(DispatchOutboxError::Storage(format!(
                "fence não monotônico na entrada {key}: {} <= {prev_fence}",
                tr.fence
            )));
        }
        prev_fence = tr.fence;
    }
    let last = entry.transitions.last().expect("transitions não é vazio");
    if last.to_state != entry.state || last.fence != entry.fence {
        return Err(DispatchOutboxError::Storage(format!(
            "estado/fence final da entrada {key} ({}, fence={}) diverge da última transição ({}, fence={})",
            entry.state, entry.fence, last.to_state, last.fence
        )));
    }
    match entry.state {
        EffectLedgerState::Commit => {
            let receipt = entry.receipt.as_ref().ok_or_else(|| {
                DispatchOutboxError::Storage(format!("entrada Commit {key} sem recibo persistido"))
            })?;
            let expected_digest = compute_provider_receipt_digest(receipt)?;
            if entry.receipt_digest.as_deref() != Some(expected_digest.as_str()) {
                return Err(DispatchOutboxError::Storage(format!(
                    "receipt_digest inconsistente na entrada Commit {key}"
                )));
            }
        }
        EffectLedgerState::ReconciliationRequired => {
            if entry
                .reason
                .as_deref()
                .map(|r| r.trim().is_empty())
                .unwrap_or(true)
            {
                return Err(DispatchOutboxError::Storage(format!(
                    "entrada RECONCILIATION_REQUIRED {key} sem motivo não vazio"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_begin_execute(
    entries: &mut BTreeMap<String, DispatchOutboxEntry>,
    idempotency_key: &str,
    request: &ExternalProviderRequest,
) -> Result<OutboxReserveOutcome, DispatchOutboxError> {
    if request.idempotency_key != idempotency_key {
        return Err(DispatchOutboxError::ConflictingRequest {
            idempotency_key: idempotency_key.to_owned(),
            expected: idempotency_key.to_owned(),
            actual: request.idempotency_key.clone(),
        });
    }

    if let Some(existing) = entries.get_mut(idempotency_key) {
        if existing.request.intent_digest != request.intent_digest {
            return Err(DispatchOutboxError::ConflictingRequest {
                idempotency_key: idempotency_key.to_owned(),
                expected: existing.request.intent_digest.clone(),
                actual: request.intent_digest.clone(),
            });
        }
        match existing.state {
            EffectLedgerState::Commit => {
                return Ok(OutboxReserveOutcome::AlreadyCommitted(existing.clone()));
            }
            EffectLedgerState::Execute | EffectLedgerState::ReconciliationRequired => {
                let reason = existing.reason.clone().unwrap_or_else(|| {
                    "despacho anterior em voo ou sem confirmação definitiva".to_owned()
                });
                return Err(DispatchOutboxError::ReconciliationRequired {
                    idempotency_key: idempotency_key.to_owned(),
                    state: existing.state,
                    reason,
                });
            }
            EffectLedgerState::Compensate => {
                let reason = existing
                    .reason
                    .clone()
                    .unwrap_or_else(|| "operação compensada".to_owned());
                return Err(DispatchOutboxError::Compensated {
                    idempotency_key: idempotency_key.to_owned(),
                    reason,
                });
            }
            EffectLedgerState::Prepare => {
                validate_effect_transition(existing.state, EffectLedgerState::Execute)?;
                let next_fence = existing.fence.checked_add(1).ok_or_else(|| {
                    DispatchOutboxError::Storage("overflow no contador de fence do outbox".into())
                })?;
                let transition = EffectLedgerTransitionRecord::new(
                    idempotency_key,
                    EffectLedgerState::Prepare,
                    EffectLedgerState::Execute,
                    next_fence,
                    None,
                    None,
                )?;
                existing.state = EffectLedgerState::Execute;
                existing.fence = next_fence;
                existing.transitions.push(transition);
                return Ok(OutboxReserveOutcome::ExecuteAcquired(existing.clone()));
            }
        }
    }

    validate_effect_transition(EffectLedgerState::Prepare, EffectLedgerState::Execute)?;
    let transition = EffectLedgerTransitionRecord::new(
        idempotency_key,
        EffectLedgerState::Prepare,
        EffectLedgerState::Execute,
        1,
        None,
        None,
    )?;
    let entry = DispatchOutboxEntry {
        idempotency_key: idempotency_key.to_owned(),
        state: EffectLedgerState::Execute,
        fence: 1,
        request: request.clone(),
        receipt_digest: None,
        receipt: None,
        reason: None,
        transitions: vec![transition],
    };
    entries.insert(idempotency_key.to_owned(), entry.clone());
    Ok(OutboxReserveOutcome::ExecuteAcquired(entry))
}

fn apply_mark_committed(
    entries: &mut BTreeMap<String, DispatchOutboxEntry>,
    idempotency_key: &str,
    receipt: &ExternalProviderReceipt,
) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
    let entry = entries
        .get_mut(idempotency_key)
        .ok_or_else(|| DispatchOutboxError::NotFound(idempotency_key.to_owned()))?;
    validate_effect_transition(entry.state, EffectLedgerState::Commit)?;
    let receipt_digest = compute_provider_receipt_digest(receipt)?;
    let next_fence = entry.fence.checked_add(1).ok_or_else(|| {
        DispatchOutboxError::Storage("overflow no contador de fence do outbox".into())
    })?;
    let transition = EffectLedgerTransitionRecord::new(
        idempotency_key,
        entry.state,
        EffectLedgerState::Commit,
        next_fence,
        Some(receipt_digest.clone()),
        None,
    )?;
    entry.state = EffectLedgerState::Commit;
    entry.fence = next_fence;
    entry.receipt_digest = Some(receipt_digest);
    entry.receipt = Some(receipt.clone());
    entry.reason = None;
    entry.transitions.push(transition);
    Ok(entry.clone())
}

fn apply_mark_reconciliation_required(
    entries: &mut BTreeMap<String, DispatchOutboxEntry>,
    idempotency_key: &str,
    reason: &str,
) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
    let entry = entries
        .get_mut(idempotency_key)
        .ok_or_else(|| DispatchOutboxError::NotFound(idempotency_key.to_owned()))?;
    validate_effect_transition(entry.state, EffectLedgerState::ReconciliationRequired)?;
    let next_fence = entry.fence.checked_add(1).ok_or_else(|| {
        DispatchOutboxError::Storage("overflow no contador de fence do outbox".into())
    })?;
    let transition = EffectLedgerTransitionRecord::new(
        idempotency_key,
        entry.state,
        EffectLedgerState::ReconciliationRequired,
        next_fence,
        None,
        Some(reason.to_owned()),
    )?;
    entry.state = EffectLedgerState::ReconciliationRequired;
    entry.fence = next_fence;
    entry.reason = Some(reason.to_owned());
    entry.transitions.push(transition);
    Ok(entry.clone())
}

fn apply_mark_compensated(
    entries: &mut BTreeMap<String, DispatchOutboxEntry>,
    idempotency_key: &str,
    reason: &str,
) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
    let entry = entries
        .get_mut(idempotency_key)
        .ok_or_else(|| DispatchOutboxError::NotFound(idempotency_key.to_owned()))?;
    validate_effect_transition(entry.state, EffectLedgerState::Compensate)?;
    let next_fence = entry.fence.checked_add(1).ok_or_else(|| {
        DispatchOutboxError::Storage("overflow no contador de fence do outbox".into())
    })?;
    let transition = EffectLedgerTransitionRecord::new(
        idempotency_key,
        entry.state,
        EffectLedgerState::Compensate,
        next_fence,
        None,
        Some(reason.to_owned()),
    )?;
    entry.state = EffectLedgerState::Compensate;
    entry.fence = next_fence;
    entry.reason = Some(reason.to_owned());
    entry.transitions.push(transition);
    Ok(entry.clone())
}

fn count_pending_reconciliation(entries: &BTreeMap<String, DispatchOutboxEntry>) -> usize {
    entries
        .values()
        .filter(|entry| {
            matches!(
                entry.state,
                EffectLedgerState::Execute | EffectLedgerState::ReconciliationRequired
            )
        })
        .count()
}

/// Implementação em memória do [`DurableDispatchOutbox`] com validação estrita das
/// transições do Effect Ledger (usada como padrão seguro em testes e instâncias locais).
#[derive(Debug, Default)]
pub struct InMemoryDurableDispatchOutbox {
    entries: Mutex<BTreeMap<String, DispatchOutboxEntry>>,
}

impl InMemoryDurableDispatchOutbox {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_entries(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, DispatchOutboxEntry>>, DispatchOutboxError>
    {
        self.entries
            .lock()
            .map_err(|_| DispatchOutboxError::Storage("mutex do outbox envenenado".into()))
    }
}

#[async_trait]
impl DurableDispatchOutbox for InMemoryDurableDispatchOutbox {
    async fn begin_execute(
        &self,
        idempotency_key: &str,
        request: &ExternalProviderRequest,
    ) -> Result<OutboxReserveOutcome, DispatchOutboxError> {
        let mut guard = self.lock_entries()?;
        apply_begin_execute(&mut guard, idempotency_key, request)
    }

    async fn mark_committed(
        &self,
        idempotency_key: &str,
        receipt: &ExternalProviderReceipt,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let mut guard = self.lock_entries()?;
        apply_mark_committed(&mut guard, idempotency_key, receipt)
    }

    async fn mark_reconciliation_required(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let mut guard = self.lock_entries()?;
        apply_mark_reconciliation_required(&mut guard, idempotency_key, reason)
    }

    async fn mark_compensated(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let mut guard = self.lock_entries()?;
        apply_mark_compensated(&mut guard, idempotency_key, reason)
    }

    async fn get_entry(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<DispatchOutboxEntry>, DispatchOutboxError> {
        let guard = self.lock_entries()?;
        Ok(guard.get(idempotency_key).cloned())
    }

    async fn pending_reconciliation_count(&self) -> Result<usize, DispatchOutboxError> {
        let guard = self.lock_entries()?;
        Ok(count_pending_reconciliation(&guard))
    }
}

#[async_trait]
impl PostCrashReconciliationSource for InMemoryDurableDispatchOutbox {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        DurableDispatchOutbox::pending_reconciliation_count(self)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Versão canônica do schema append-only NDJSON/WAL do [`FileDurableDispatchOutbox`].
pub const OUTBOX_WAL_SCHEMA_VERSION: u32 = 1;

/// Capacidade padrão da fila assíncrona do actor dedicado de persistência do outbox.
pub const OUTBOX_ACTOR_CHANNEL_CAPACITY: usize = 1024;

/// Registro append-only (uma linha JSON por transição validada) persistido no WAL
/// NDJSON do [`FileDurableDispatchOutbox`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutboxWalRecord {
    /// Persiste o estado completo e validado de uma entrada após transição monotônica.
    UpsertEntry {
        schema_version: u32,
        entry: DispatchOutboxEntry,
    },
}

/// Formato físico detectado ao carregar o arquivo do outbox durável.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxStorageFormat {
    /// Arquivo ausente ou vazio.
    Empty,
    /// Snapshot JSON legado (`BTreeMap<String, DispatchOutboxEntry>`).
    LegacyJsonSnapshot,
    /// Log append-only NDJSON/WAL (`OutboxWalRecord` por linha).
    AppendOnlyWal,
}

/// Resultado da carga retrocompatível do arquivo do outbox durável.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedOutbox {
    pub entries: BTreeMap<String, DispatchOutboxEntry>,
    pub format: OutboxStorageFormat,
    pub wal_record_count: usize,
    pub obsolete_records: usize,
    /// Digest BLAKE3 encadeado da cauda do WAL (genesis quando vazio ou snapshot legado).
    pub tail_chain_digest: Digest32,
    /// `idempotency_key` do último registro válido do WAL, quando presente.
    pub tail_idempotency_key: Option<String>,
    /// `fence` do último registro válido do WAL, quando presente.
    pub tail_fence: Option<u64>,
}

/// Política de compactação periódica do WAL append-only do [`FileDurableDispatchOutbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxWalCompactionConfig {
    /// Número mínimo de registros obsoletos acumulados antes de acionar compactação atômica.
    pub min_obsolete_records: usize,
}

impl Default for OutboxWalCompactionConfig {
    fn default() -> Self {
        Self {
            min_obsolete_records: 256,
        }
    }
}

/// Contrato de comandos enviados pelo handle assíncrono do outbox para o actor
/// dedicado de persistência append-only em thread OS separada.
#[derive(Debug)]
pub enum OutboxActorCommand {
    BeginExecute {
        idempotency_key: String,
        request: ExternalProviderRequest,
        reply: tokio::sync::oneshot::Sender<Result<OutboxReserveOutcome, DispatchOutboxError>>,
    },
    MarkCommitted {
        idempotency_key: String,
        receipt: ExternalProviderReceipt,
        reply: tokio::sync::oneshot::Sender<Result<DispatchOutboxEntry, DispatchOutboxError>>,
    },
    MarkReconciliationRequired {
        idempotency_key: String,
        reason: String,
        reply: tokio::sync::oneshot::Sender<Result<DispatchOutboxEntry, DispatchOutboxError>>,
    },
    MarkCompensated {
        idempotency_key: String,
        reason: String,
        reply: tokio::sync::oneshot::Sender<Result<DispatchOutboxEntry, DispatchOutboxError>>,
    },
    GetEntry {
        idempotency_key: String,
        reply:
            tokio::sync::oneshot::Sender<Result<Option<DispatchOutboxEntry>, DispatchOutboxError>>,
    },
    PendingReconciliationCount {
        reply: tokio::sync::oneshot::Sender<Result<usize, DispatchOutboxError>>,
    },
    /// Consulta diagnóstica da chave passando pelo [`ChecksummedBloomFilter`] do actor
    /// com fallback autoritativo obrigatório (`DB-T14b`).
    LookupEntryWithFilterDiagnostics {
        idempotency_key: String,
        reply: tokio::sync::oneshot::Sender<
            Result<FilterLookupOutcome<DispatchOutboxEntry>, DispatchOutboxError>,
        >,
    },
    /// Injeção determinística de corrupção de 1 bit no [`ChecksummedBloomFilter`] do actor
    /// sem recomputar o checksum BLAKE3, retornando o índice do bit invertido (`DB-T14b`).
    InjectBloomFilterBitCorruption {
        idempotency_key: String,
        reply: tokio::sync::oneshot::Sender<Result<usize, DispatchOutboxError>>,
    },
    /// Saturação determinística dos bits de sondagem de `idempotency_key` no
    /// [`ChecksummedBloomFilter`] do actor (preservando checksums BLAKE3 válidos) sem
    /// inserir a chave no armazenamento autoritativo, para validar falso positivo (`DB-T14`).
    SaturateBloomFilterForKey {
        idempotency_key: String,
        reply: tokio::sync::oneshot::Sender<Result<usize, DispatchOutboxError>>,
    },
    /// Solicita compactação/truncamento explícito do WAL do outbox até
    /// `requested_truncate_seq`, enforçando em modo fail-closed a barreira
    /// `min(checkpoint_seq, replication_ack_seq)` (`DB-T22` / [`ERR_UNSAFE_RECLAIM_SEQ`]).
    CompactWalBounded {
        requested_truncate_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
        reply: tokio::sync::oneshot::Sender<Result<u64, DispatchOutboxError>>,
    },
}

/// Pontos determinísticos de injeção de falha no ciclo de compactação e recovery
/// do WAL do [`FileDurableDispatchOutbox`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxWalFaultPoint {
    /// Falha determinística durante o replay de recovery do WAL após processar
    /// `record_index` (1-indexado) registros válidos.
    RecoveryAfterRecord { record_index: usize },
    /// Falha determinística ao concluir a carga do WAL antes de disponibilizar o outbox.
    RecoveryBeforeReady,
    /// Falha determinística no meio da escrita do arquivo temporário de compactação
    /// após gravar `records_written` (1-indexado) registros.
    CompactionMidWrite { records_written: usize },
    /// Falha determinística após `fsync` do arquivo temporário de compactação e
    /// imediatamente antes do `rename` atômico sobre o WAL principal.
    CompactionBeforeRename,
    /// Falha determinística após o `rename` atômico do WAL compactado e `fsync` do
    /// diretório pai, imediatamente antes da promoção atômica de `<wal>.anchor.pending.json`
    /// para `<wal>.anchor.json` (limpando `compaction_epoch_candidate`, `RD-L3` / `DB-T30`).
    CompactionBeforeAnchorCommit,
    /// Falha determinística imediatamente após o `rename` atômico do WAL compactado,
    /// antes de confirmar o término da compactação ao chamador.
    CompactionAfterRename,
    /// Falha determinística após `file.sync_data()` de um append no WAL e
    /// imediatamente antes de persistir atomicamente o sidecar de âncora da cauda.
    AfterAppendSyncBeforeAnchorPersist,
}

/// Hook determinístico de falha para testes de crash/recovery e compactação do WAL
/// do [`FileDurableDispatchOutbox`].
///
/// Retorna `Err(motivo)` para injetar falha fail-closed no ponto informado ou `Ok(())`
/// para prosseguir normalmente.
pub type OutboxWalFaultHook = Arc<dyn Fn(OutboxWalFaultPoint) -> Result<(), String> + Send + Sync>;

fn invoke_wal_fault_hook(
    fault_hook: Option<&OutboxWalFaultHook>,
    point: OutboxWalFaultPoint,
) -> Result<(), DispatchOutboxError> {
    if let Some(hook) = fault_hook {
        hook(point).map_err(|reason| {
            DispatchOutboxError::Storage(format!(
                "falha determinística injetada no WAL ({point:?}): {reason}"
            ))
        })?;
    }
    Ok(())
}

struct LoadedOutboxWithCheckpoints {
    loaded: LoadedOutbox,
    prefix_digests: [Option<Digest32>; 3],
}

struct WalStreamingAccumulator {
    entries: BTreeMap<String, DispatchOutboxEntry>,
    wal_record_count: usize,
    obsolete_records: usize,
    tail_chain_digest: Digest32,
    tail_idempotency_key: Option<String>,
    tail_fence: Option<u64>,
    checkpoint_counts: [Option<usize>; 3],
    prefix_digests: [Option<Digest32>; 3],
}

impl WalStreamingAccumulator {
    fn new(checkpoint_counts: [Option<usize>; 3]) -> Self {
        Self {
            entries: BTreeMap::new(),
            wal_record_count: 0,
            obsolete_records: 0,
            tail_chain_digest: wal_tail_genesis_digest(),
            tail_idempotency_key: None,
            tail_fence: None,
            checkpoint_counts,
            prefix_digests: [None, None, None],
        }
    }

    fn apply_line(
        &mut self,
        trimmed: &str,
        line_idx: usize,
        fault_hook: Option<&OutboxWalFaultHook>,
    ) -> Result<(), DispatchOutboxError> {
        let record: OutboxWalRecord = serde_json::from_str(trimmed).map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "registro WAL NDJSON corrompido na linha {line_idx}: {e}"
            ))
        })?;
        match record {
            OutboxWalRecord::UpsertEntry {
                schema_version,
                entry,
            } => {
                if schema_version != OUTBOX_WAL_SCHEMA_VERSION {
                    return Err(DispatchOutboxError::Storage(format!(
                        "versão de schema WAL não suportada na linha {line_idx}: esperado {}, recebido {schema_version}",
                        OUTBOX_WAL_SCHEMA_VERSION
                    )));
                }
                validate_outbox_entry(&entry.idempotency_key, &entry)?;
                if let Some(existing) = self.entries.get(&entry.idempotency_key) {
                    if existing.request.intent_digest != entry.request.intent_digest {
                        return Err(DispatchOutboxError::Storage(format!(
                            "divergência de intent_digest no WAL na linha {line_idx} para {}",
                            entry.idempotency_key
                        )));
                    }
                    if entry.fence <= existing.fence {
                        return Err(DispatchOutboxError::Storage(format!(
                            "fence não monotônico no WAL na linha {line_idx} para {}: {} <= {}",
                            entry.idempotency_key, entry.fence, existing.fence
                        )));
                    }
                    self.obsolete_records += 1;
                }
                self.tail_chain_digest = chain_wal_record_digest(self.tail_chain_digest, trimmed);
                self.tail_idempotency_key = Some(entry.idempotency_key.clone());
                self.tail_fence = Some(entry.fence);
                self.entries.insert(entry.idempotency_key.clone(), entry);
                self.wal_record_count += 1;
                for (idx, target) in self.checkpoint_counts.iter().enumerate() {
                    if *target == Some(self.wal_record_count) {
                        self.prefix_digests[idx] = Some(self.tail_chain_digest);
                    }
                }
                invoke_wal_fault_hook(
                    fault_hook,
                    OutboxWalFaultPoint::RecoveryAfterRecord {
                        record_index: self.wal_record_count,
                    },
                )?;
            }
        }
        Ok(())
    }

    fn finish(self) -> LoadedOutboxWithCheckpoints {
        LoadedOutboxWithCheckpoints {
            loaded: LoadedOutbox {
                entries: self.entries,
                format: OutboxStorageFormat::AppendOnlyWal,
                wal_record_count: self.wal_record_count,
                obsolete_records: self.obsolete_records,
                tail_chain_digest: self.tail_chain_digest,
                tail_idempotency_key: self.tail_idempotency_key,
                tail_fence: self.tail_fence,
            },
            prefix_digests: self.prefix_digests,
        }
    }
}

fn load_outbox_from_reader_with_checkpoints<R: BufRead>(
    mut reader: R,
    fault_hook: Option<&OutboxWalFaultHook>,
    checkpoint_counts: [Option<usize>; 3],
) -> Result<LoadedOutboxWithCheckpoints, DispatchOutboxError> {
    let mut line_buf = String::new();
    let mut line_idx = 0usize;
    let mut first_line_raw = None;
    let mut first_line_idx = 0usize;

    loop {
        line_buf.clear();
        let bytes = reader.read_line(&mut line_buf).map_err(|e| {
            DispatchOutboxError::Storage(format!("falha ao ler arquivo do outbox durável: {e}"))
        })?;
        if bytes == 0 {
            break;
        }
        line_idx += 1;
        if !line_buf.trim().is_empty() {
            first_line_raw = Some(line_buf.clone());
            first_line_idx = line_idx;
            break;
        }
    }

    let Some(first_raw) = first_line_raw else {
        return Ok(LoadedOutboxWithCheckpoints {
            loaded: LoadedOutbox {
                entries: BTreeMap::new(),
                format: OutboxStorageFormat::Empty,
                wal_record_count: 0,
                obsolete_records: 0,
                tail_chain_digest: wal_tail_genesis_digest(),
                tail_idempotency_key: None,
                tail_fence: None,
            },
            prefix_digests: [None, None, None],
        });
    };

    if serde_json::from_str::<OutboxWalRecord>(first_raw.trim()).is_ok() {
        let mut acc = WalStreamingAccumulator::new(checkpoint_counts);
        acc.apply_line(first_raw.trim(), first_line_idx, fault_hook)?;

        loop {
            line_buf.clear();
            let bytes = reader.read_line(&mut line_buf).map_err(|e| {
                DispatchOutboxError::Storage(format!("falha ao ler arquivo do outbox durável: {e}"))
            })?;
            if bytes == 0 {
                break;
            }
            line_idx += 1;
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                continue;
            }
            acc.apply_line(trimmed, line_idx, fault_hook)?;
        }

        return Ok(acc.finish());
    }

    let mut full_raw = first_raw;
    reader.read_to_string(&mut full_raw).map_err(|e| {
        DispatchOutboxError::Storage(format!("falha ao ler arquivo do outbox durável: {e}"))
    })?;
    let loaded: BTreeMap<String, DispatchOutboxEntry> =
        serde_json::from_str(&full_raw).map_err(|e| {
            DispatchOutboxError::Storage(format!("JSON corrompido no outbox durável: {e}"))
        })?;
    for (key, entry) in &loaded {
        validate_outbox_entry(key, entry)?;
    }
    let count = loaded.len();
    Ok(LoadedOutboxWithCheckpoints {
        loaded: LoadedOutbox {
            entries: loaded,
            format: OutboxStorageFormat::LegacyJsonSnapshot,
            wal_record_count: count,
            obsolete_records: 0,
            tail_chain_digest: wal_tail_genesis_digest(),
            tail_idempotency_key: None,
            tail_fence: None,
        },
        prefix_digests: [None, None, None],
    })
}

/// Carrega entradas do outbox durável a partir de texto bruto, suportando de forma
/// retrocompatível tanto snapshots JSON legados (`BTreeMap`) quanto o WAL append-only
/// em formato NDJSON (`OutboxWalRecord`), com validação estrita fail-closed.
pub fn load_outbox_entries_from_str(raw: &str) -> Result<LoadedOutbox, DispatchOutboxError> {
    load_outbox_entries_from_str_with_fault_hook(raw, None)
}

/// Variante de [`load_outbox_entries_from_str`] com hook determinístico opcional
/// de injeção de falha durante o replay de recovery do WAL.
pub fn load_outbox_entries_from_str_with_fault_hook(
    raw: &str,
    fault_hook: Option<&OutboxWalFaultHook>,
) -> Result<LoadedOutbox, DispatchOutboxError> {
    load_outbox_from_reader_with_checkpoints(
        Cursor::new(raw.as_bytes()),
        fault_hook,
        [None, None, None],
    )
    .map(|res| res.loaded)
}

fn load_outbox_file_with_checkpoints(
    path: &Path,
    fault_hook: Option<&OutboxWalFaultHook>,
    checkpoint_counts: [Option<usize>; 3],
) -> Result<LoadedOutboxWithCheckpoints, DispatchOutboxError> {
    if !path.exists() {
        return Ok(LoadedOutboxWithCheckpoints {
            loaded: LoadedOutbox {
                entries: BTreeMap::new(),
                format: OutboxStorageFormat::Empty,
                wal_record_count: 0,
                obsolete_records: 0,
                tail_chain_digest: wal_tail_genesis_digest(),
                tail_idempotency_key: None,
                tail_fence: None,
            },
            prefix_digests: [None, None, None],
        });
    }
    let file = fs::File::open(path).map_err(|e| {
        DispatchOutboxError::Storage(format!(
            "falha ao ler arquivo do outbox durável ({}): {e}",
            path.display()
        ))
    })?;
    let reader = BufReader::new(file);
    load_outbox_from_reader_with_checkpoints(reader, fault_hook, checkpoint_counts).map_err(|err| {
        match err {
            DispatchOutboxError::Storage(msg) => {
                DispatchOutboxError::Storage(format!("{msg} ({})", path.display()))
            }
            other => other,
        }
    })
}

/// Carrega o arquivo de outbox durável em disco usando leitura streaming em passagem única (`O(W)`).
pub fn load_outbox_file(path: &Path) -> Result<LoadedOutbox, DispatchOutboxError> {
    load_outbox_file_with_fault_hook(path, None)
}

/// Variante de [`load_outbox_file`] com hook determinístico opcional de injeção
/// de falha durante o replay de recovery do WAL em passagem única streaming (`O(W)`).
pub fn load_outbox_file_with_fault_hook(
    path: &Path,
    fault_hook: Option<&OutboxWalFaultHook>,
) -> Result<LoadedOutbox, DispatchOutboxError> {
    load_outbox_file_with_checkpoints(path, fault_hook, [None, None, None]).map(|res| res.loaded)
}

const DEFAULT_OUTBOX_BLOOM_MIN_BITS: usize = 4096;
const DEFAULT_OUTBOX_BLOOM_HASH_COUNT: u8 = 4;

fn build_outbox_bloom_filter(
    entries: &BTreeMap<String, DispatchOutboxEntry>,
) -> ChecksummedBloomFilter {
    let target_bits = entries
        .len()
        .saturating_mul(16)
        .max(DEFAULT_OUTBOX_BLOOM_MIN_BITS)
        .next_multiple_of(8);
    ChecksummedBloomFilter::from_keys(
        target_bits,
        DEFAULT_OUTBOX_BLOOM_HASH_COUNT,
        entries.keys().map(String::as_str),
    )
    .expect("parâmetros internos do ChecksummedBloomFilter do outbox devem ser válidos")
}

fn sync_parent_dir(path: &Path) -> Result<(), DispatchOutboxError> {
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = fs::File::open(dir_path).map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "falha ao abrir diretório pai ({}) para fsync: {e}",
                dir_path.display()
            ))
        })?;
        dir.sync_all().map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "falha ao sincronizar diretório pai ({}) após rename atômico: {e}",
                dir_path.display()
            ))
        })?;
    }
    Ok(())
}

fn persist_outbox_wal_tail_anchor_atomic(
    anchor_path: &Path,
    anchor: &OutboxWalTailAnchor,
) -> Result<(), DispatchOutboxError> {
    if let Some(parent) = anchor_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                DispatchOutboxError::Storage(format!(
                    "falha ao criar diretório do sidecar de âncora ({}): {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        anchor_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("exec-outbox-anchor"),
        std::process::id(),
        uuid::Uuid::now_v7()
    );
    let tmp_path = anchor_path.with_file_name(tmp_name);
    let encoded = serde_json::to_vec(anchor).map_err(|e| {
        DispatchOutboxError::Storage(format!(
            "falha ao serializar sidecar de âncora da cauda do WAL: {e}"
        ))
    })?;
    let mut tmp_file = fs::File::create(&tmp_path).map_err(|e| {
        DispatchOutboxError::Storage(format!(
            "falha ao criar arquivo temporário do sidecar de âncora ({}): {e}",
            tmp_path.display()
        ))
    })?;
    if let Err(e) = tmp_file.write_all(&encoded) {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(DispatchOutboxError::Storage(format!(
            "falha ao gravar sidecar temporário de âncora ({}): {e}",
            tmp_path.display()
        )));
    }
    if let Err(e) = tmp_file.sync_all() {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(DispatchOutboxError::Storage(format!(
            "falha ao sincronizar (fsync) sidecar temporário de âncora ({}): {e}",
            tmp_path.display()
        )));
    }
    drop(tmp_file);
    fs::rename(&tmp_path, anchor_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        DispatchOutboxError::Storage(format!(
            "falha ao renomear atomicamente sidecar de âncora para {}: {e}",
            anchor_path.display()
        ))
    })?;
    sync_parent_dir(anchor_path)?;
    Ok(())
}

fn load_outbox_wal_tail_anchor(
    anchor_path: &Path,
) -> Result<OutboxWalTailAnchor, DispatchOutboxError> {
    let raw = fs::read_to_string(anchor_path).map_err(|e| {
        DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: falha ao ler sidecar de âncora da cauda '{}': {e}",
            anchor_path.display()
        ))
    })?;
    serde_json::from_str(&raw).map_err(|e| {
        DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: sidecar de âncora da cauda corrompido '{}': {e}",
            anchor_path.display()
        ))
    })
}

struct OutboxWalActor {
    path: PathBuf,
    entries: BTreeMap<String, DispatchOutboxEntry>,
    bloom_filter: ChecksummedBloomFilter,
    tail_chain_digest: Digest32,
    file: Option<fs::File>,
    needs_compaction_before_append: bool,
    wal_record_count: usize,
    obsolete_records: usize,
    compaction_config: OutboxWalCompactionConfig,
    fault_hook: Option<OutboxWalFaultHook>,
}

impl OutboxWalActor {
    fn new(
        path: PathBuf,
        loaded: LoadedOutbox,
        initial_tail_chain_digest: Digest32,
        compaction_config: OutboxWalCompactionConfig,
        fault_hook: Option<OutboxWalFaultHook>,
    ) -> Self {
        let needs_compaction_before_append =
            loaded.format == OutboxStorageFormat::LegacyJsonSnapshot;
        let bloom_filter = build_outbox_bloom_filter(&loaded.entries);
        Self {
            path,
            entries: loaded.entries,
            bloom_filter,
            tail_chain_digest: initial_tail_chain_digest,
            file: None,
            needs_compaction_before_append,
            wal_record_count: loaded.wal_record_count,
            obsolete_records: loaded.obsolete_records,
            compaction_config,
            fault_hook,
        }
    }

    fn run(mut self, mut rx: tokio::sync::mpsc::Receiver<OutboxActorCommand>) {
        while let Some(cmd) = rx.blocking_recv() {
            match cmd {
                OutboxActorCommand::BeginExecute {
                    idempotency_key,
                    request,
                    reply,
                } => {
                    let result = self.handle_begin_execute(&idempotency_key, &request);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::MarkCommitted {
                    idempotency_key,
                    receipt,
                    reply,
                } => {
                    let result = self.handle_mark_committed(&idempotency_key, &receipt);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::MarkReconciliationRequired {
                    idempotency_key,
                    reason,
                    reply,
                } => {
                    let result =
                        self.handle_mark_reconciliation_required(&idempotency_key, &reason);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::MarkCompensated {
                    idempotency_key,
                    reason,
                    reply,
                } => {
                    let result = self.handle_mark_compensated(&idempotency_key, &reason);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::GetEntry {
                    idempotency_key,
                    reply,
                } => {
                    let entry = self.handle_get_entry(&idempotency_key);
                    let _ = reply.send(Ok(entry));
                }
                OutboxActorCommand::PendingReconciliationCount { reply } => {
                    let _ = reply.send(Ok(count_pending_reconciliation(&self.entries)));
                }
                OutboxActorCommand::LookupEntryWithFilterDiagnostics {
                    idempotency_key,
                    reply,
                } => {
                    let outcome =
                        self.handle_lookup_entry_with_filter_diagnostics(&idempotency_key);
                    let _ = reply.send(Ok(outcome));
                }
                OutboxActorCommand::InjectBloomFilterBitCorruption {
                    idempotency_key,
                    reply,
                } => {
                    let result = self.handle_inject_bloom_filter_bit_corruption(&idempotency_key);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::SaturateBloomFilterForKey {
                    idempotency_key,
                    reply,
                } => {
                    let result = self.handle_saturate_bloom_filter_for_key(&idempotency_key);
                    let _ = reply.send(result);
                }
                OutboxActorCommand::CompactWalBounded {
                    requested_truncate_seq,
                    checkpoint_seq,
                    replication_ack_seq,
                    reply,
                } => {
                    let result = self.handle_compact_wal_bounded(
                        requested_truncate_seq,
                        checkpoint_seq,
                        replication_ack_seq,
                    );
                    let _ = reply.send(result);
                }
            }
        }
    }

    fn handle_get_entry(&self, idempotency_key: &str) -> Option<DispatchOutboxEntry> {
        match self.handle_lookup_entry_with_filter_diagnostics(idempotency_key) {
            FilterLookupOutcome::AuthoritativeHit(entry) => Some(entry),
            FilterLookupOutcome::ConfirmedAbsent | FilterLookupOutcome::FalsePositiveCleared => {
                None
            }
            FilterLookupOutcome::CorruptionDetectedFallback {
                error,
                authoritative_value,
            } => {
                tracing::warn!(
                    error = %error,
                    idempotency_key = %idempotency_key,
                    "corrupção detectada no ChecksummedBloomFilter do outbox; fallback autoritativo executado"
                );
                authoritative_value
            }
        }
    }

    fn handle_lookup_entry_with_filter_diagnostics(
        &self,
        idempotency_key: &str,
    ) -> FilterLookupOutcome<DispatchOutboxEntry> {
        self.bloom_filter
            .lookup_with_authoritative_fallback(idempotency_key, |k| self.entries.get(k).cloned())
    }

    fn handle_inject_bloom_filter_bit_corruption(
        &mut self,
        idempotency_key: &str,
    ) -> Result<usize, DispatchOutboxError> {
        let bit_index = self.bloom_filter.probe_positions(idempotency_key)[0];
        self.bloom_filter.flip_bit_without_rechecksum(bit_index);
        Ok(bit_index)
    }

    fn handle_saturate_bloom_filter_for_key(
        &mut self,
        idempotency_key: &str,
    ) -> Result<usize, DispatchOutboxError> {
        if self.entries.contains_key(idempotency_key) {
            return Err(DispatchOutboxError::Storage(format!(
                "FAIL_CLOSED: chave {idempotency_key} já existe no armazenamento autoritativo; saturação de falso positivo exige chave ausente"
            )));
        }
        let saturated_bits = self.bloom_filter.probe_positions(idempotency_key).len();
        self.bloom_filter.insert(idempotency_key);
        Ok(saturated_bits)
    }

    fn handle_compact_wal_bounded(
        &mut self,
        requested_truncate_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
    ) -> Result<u64, DispatchOutboxError> {
        let safe_reclaim_seq = arkhe_wormgraph::retention::validate_wal_truncation(
            requested_truncate_seq,
            checkpoint_seq,
            replication_ack_seq,
        )
        .map_err(|err| DispatchOutboxError::UnsafeWalTruncation(err.to_string()))?;
        self.compact_atomic()?;
        Ok(safe_reclaim_seq)
    }

    fn rollback_entry(
        entries: &mut BTreeMap<String, DispatchOutboxEntry>,
        key: &str,
        previous: Option<DispatchOutboxEntry>,
    ) {
        match previous {
            Some(old) => {
                entries.insert(key.to_owned(), old);
            }
            None => {
                entries.remove(key);
            }
        }
    }

    fn handle_begin_execute(
        &mut self,
        idempotency_key: &str,
        request: &ExternalProviderRequest,
    ) -> Result<OutboxReserveOutcome, DispatchOutboxError> {
        let previous = self.entries.get(idempotency_key).cloned();
        let outcome = apply_begin_execute(&mut self.entries, idempotency_key, request)?;
        if let OutboxReserveOutcome::ExecuteAcquired(ref entry) = outcome {
            self.persist_mutation(idempotency_key, previous, entry)?;
        }
        Ok(outcome)
    }

    fn handle_mark_committed(
        &mut self,
        idempotency_key: &str,
        receipt: &ExternalProviderReceipt,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let previous = self.entries.get(idempotency_key).cloned();
        let entry = apply_mark_committed(&mut self.entries, idempotency_key, receipt)?;
        self.persist_mutation(idempotency_key, previous, &entry)?;
        Ok(entry)
    }

    fn handle_mark_reconciliation_required(
        &mut self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let previous = self.entries.get(idempotency_key).cloned();
        let entry = apply_mark_reconciliation_required(&mut self.entries, idempotency_key, reason)?;
        self.persist_mutation(idempotency_key, previous, &entry)?;
        Ok(entry)
    }

    fn handle_mark_compensated(
        &mut self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let previous = self.entries.get(idempotency_key).cloned();
        let entry = apply_mark_compensated(&mut self.entries, idempotency_key, reason)?;
        self.persist_mutation(idempotency_key, previous, &entry)?;
        Ok(entry)
    }

    fn persist_mutation(
        &mut self,
        key: &str,
        previous: Option<DispatchOutboxEntry>,
        updated: &DispatchOutboxEntry,
    ) -> Result<(), DispatchOutboxError> {
        if self.needs_compaction_before_append {
            if let Err(err) = self.compact_atomic() {
                Self::rollback_entry(&mut self.entries, key, previous);
                return Err(err);
            }
            self.needs_compaction_before_append = false;
            return Ok(());
        }

        if let Err(err) = self.append_record(updated) {
            Self::rollback_entry(&mut self.entries, key, previous);
            return Err(err);
        }

        self.bloom_filter.insert(key);
        self.wal_record_count += 1;
        if previous.is_some() {
            self.obsolete_records += 1;
        }

        if self.should_compact() {
            self.compact_atomic()?;
        }
        Ok(())
    }

    fn should_compact(&self) -> bool {
        let min = self.compaction_config.min_obsolete_records.max(1);
        self.obsolete_records >= min && self.obsolete_records >= self.entries.len() / 2
    }

    fn ensure_parent_dir(&self) -> Result<(), DispatchOutboxError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    DispatchOutboxError::Storage(format!(
                        "falha ao criar diretório do outbox durável ({}): {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn open_append_file(&self) -> Result<fs::File, DispatchOutboxError> {
        self.ensure_parent_dir()?;
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                DispatchOutboxError::Storage(format!(
                    "falha ao abrir WAL append-only do outbox ({}): {e}",
                    self.path.display()
                ))
            })
    }

    fn ensure_append_file(&mut self) -> Result<&mut fs::File, DispatchOutboxError> {
        if self.file.is_none() {
            self.file = Some(self.open_append_file()?);
        }
        Ok(self.file.as_mut().expect("descritor WAL inicializado"))
    }

    fn rollback_wal_append(
        &mut self,
        pre_append_len: u64,
        path_display: &str,
    ) -> Result<(), DispatchOutboxError> {
        let file = self.ensure_append_file()?;
        file.set_len(pre_append_len).map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "falha ao truncar WAL do outbox para offset anterior {pre_append_len} ({path_display}): {e}"
            ))
        })?;
        file.sync_data().map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "falha ao sincronizar (fdatasync) rollback do WAL do outbox ({path_display}): {e}"
            ))
        })?;
        Ok(())
    }

    fn append_record(&mut self, entry: &DispatchOutboxEntry) -> Result<(), DispatchOutboxError> {
        let record = OutboxWalRecord::UpsertEntry {
            schema_version: OUTBOX_WAL_SCHEMA_VERSION,
            entry: entry.clone(),
        };
        let mut encoded = serde_json::to_vec(&record).map_err(|e| {
            DispatchOutboxError::Storage(format!("falha ao serializar registro WAL do outbox: {e}"))
        })?;
        encoded.push(b'\n');

        let path_display = self.path.display().to_string();
        let pre_append_len = {
            let file = self.ensure_append_file()?;
            let len = file
                .metadata()
                .map_err(|e| {
                    DispatchOutboxError::Storage(format!(
                        "falha ao consultar tamanho atual do WAL do outbox ({path_display}): {e}"
                    ))
                })?
                .len();
            if let Err(e) = file.write_all(&encoded) {
                let _ = file.set_len(len).and_then(|()| file.sync_data());
                return Err(DispatchOutboxError::Storage(format!(
                    "falha ao anexar registro WAL do outbox ({path_display}): {e}"
                )));
            }
            if let Err(e) = file.sync_data() {
                let _ = file.set_len(len).and_then(|()| file.sync_data());
                return Err(DispatchOutboxError::Storage(format!(
                    "falha ao sincronizar (fdatasync) WAL do outbox ({path_display}): {e}"
                )));
            }
            len
        };

        // Atualização incremental O(L) do digest encadeado da cauda sem reler o WAL inteiro.
        let trimmed_line = match std::str::from_utf8(&encoded[..encoded.len() - 1]) {
            Ok(line) => line,
            Err(e) => {
                if let Err(rollback_err) = self.rollback_wal_append(pre_append_len, &path_display) {
                    return Err(DispatchOutboxError::Storage(format!(
                        "FAIL_CLOSED: falha ao decodificar UTF-8 do registro WAL serializado: {e}; falha adicional no rollback do WAL ({rollback_err})"
                    )));
                }
                return Err(DispatchOutboxError::Storage(format!(
                    "falha ao decodificar UTF-8 do registro WAL serializado: {e}"
                )));
            }
        };
        let next_digest = chain_wal_record_digest(self.tail_chain_digest, trimmed_line);
        let anchor = OutboxWalTailAnchor {
            expected_wal_record_count: self.wal_record_count + 1,
            tail_idempotency_key: entry.idempotency_key.clone(),
            tail_fence: entry.fence,
            tail_chain_digest: next_digest.to_hex(),
            compaction_epoch_candidate: None,
        };
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&self.path);
        let persist_result = invoke_wal_fault_hook(
            self.fault_hook.as_ref(),
            OutboxWalFaultPoint::AfterAppendSyncBeforeAnchorPersist,
        )
        .and_then(|()| persist_outbox_wal_tail_anchor_atomic(&anchor_path, &anchor));

        if let Err(err) = persist_result {
            if let Err(rollback_err) = self.rollback_wal_append(pre_append_len, &path_display) {
                return Err(DispatchOutboxError::Storage(format!(
                    "FAIL_CLOSED: {err}; falha adicional ao reverter cauda do WAL ({rollback_err})"
                )));
            }
            return Err(err);
        }
        self.tail_chain_digest = next_digest;
        Ok(())
    }

    fn compact_atomic(&mut self) -> Result<(), DispatchOutboxError> {
        self.ensure_parent_dir()?;
        let tmp_name = format!(
            ".{}.wal.tmp.{}.{}",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("exec-outbox"),
            std::process::id(),
            uuid::Uuid::now_v7()
        );
        let tmp_path = self.path.with_file_name(tmp_name);
        let tmp_file = fs::File::create(&tmp_path).map_err(|e| {
            DispatchOutboxError::Storage(format!(
                "falha ao criar arquivo temporário de compactação do WAL ({}): {e}",
                tmp_path.display()
            ))
        })?;
        let mut writer = std::io::BufWriter::new(tmp_file);
        let mut compacted_digest = wal_tail_genesis_digest();
        let mut last_key = String::new();
        let mut last_fence = 0u64;
        let mut compacted_count = 0usize;
        for (idx, entry) in self.entries.values().enumerate() {
            let record = OutboxWalRecord::UpsertEntry {
                schema_version: OUTBOX_WAL_SCHEMA_VERSION,
                entry: entry.clone(),
            };
            let serialized_line = match serde_json::to_string(&record) {
                Ok(line) => line,
                Err(e) => {
                    drop(writer);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(DispatchOutboxError::Storage(format!(
                        "falha ao serializar registro compactado do WAL ({}): {e}",
                        tmp_path.display()
                    )));
                }
            };
            if let Err(e) = writer
                .write_all(serialized_line.as_bytes())
                .and_then(|()| writer.write_all(b"\n"))
            {
                drop(writer);
                let _ = fs::remove_file(&tmp_path);
                return Err(DispatchOutboxError::Storage(format!(
                    "falha ao gravar registro compactado no WAL ({}): {e}",
                    tmp_path.display()
                )));
            }
            compacted_digest = chain_wal_record_digest(compacted_digest, &serialized_line);
            last_key = entry.idempotency_key.clone();
            last_fence = entry.fence;
            compacted_count += 1;
            if let Err(err) = invoke_wal_fault_hook(
                self.fault_hook.as_ref(),
                OutboxWalFaultPoint::CompactionMidWrite {
                    records_written: idx + 1,
                },
            ) {
                drop(writer);
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }
        writer.flush().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DispatchOutboxError::Storage(format!(
                "falha ao descarregar buffer de compactação do WAL ({}): {e}",
                tmp_path.display()
            ))
        })?;
        let tmp_file = writer.into_inner().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DispatchOutboxError::Storage(format!(
                "falha ao finalizar buffer de compactação do WAL ({}): {e}",
                tmp_path.display()
            ))
        })?;
        tmp_file.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DispatchOutboxError::Storage(format!(
                "falha ao sincronizar (fsync) compactação do WAL ({}): {e}",
                tmp_path.display()
            ))
        })?;
        drop(tmp_file);

        let anchor_path = OutboxWalTailAnchor::sidecar_path(&self.path);
        let compacted_anchor = if compacted_count > 0 {
            Some(OutboxWalTailAnchor {
                expected_wal_record_count: compacted_count,
                tail_idempotency_key: last_key,
                tail_fence: last_fence,
                tail_chain_digest: compacted_digest.to_hex(),
                compaction_epoch_candidate: None,
            })
        } else {
            None
        };

        // Fecha o descritor persistente antes do rename atômico para compatibilidade POSIX/Windows.
        self.file = None;
        if let Some(ref candidate_anchor) = compacted_anchor {
            if anchor_path.exists() {
                let mut staged_anchor = match load_outbox_wal_tail_anchor(&anchor_path) {
                    Ok(anchor) => anchor,
                    Err(err) => {
                        let _ = fs::remove_file(&tmp_path);
                        return Err(err);
                    }
                };
                staged_anchor.compaction_epoch_candidate = Some(Box::new(candidate_anchor.clone()));
                if let Err(err) =
                    persist_outbox_wal_tail_anchor_atomic(&anchor_path, &staged_anchor)
                {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
            }
        }
        if let Err(err) = invoke_wal_fault_hook(
            self.fault_hook.as_ref(),
            OutboxWalFaultPoint::CompactionBeforeRename,
        ) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        // Fase 1 (commit crash-safe em 2 fases): grava `<wal>.anchor.pending.json` com
        // `sync_all()` + `sync_parent_dir()` antes de trocar o WAL principal.
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&self.path);
        if let Some(ref compacted_anchor) = compacted_anchor {
            if let Err(err) =
                persist_outbox_wal_tail_anchor_atomic(&pending_anchor_path, compacted_anchor)
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }

        // Fase 2: troca atômica do WAL compactado + fsync do diretório pai.
        if let Err(e) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            if compacted_anchor.is_some() {
                let _ = fs::remove_file(&pending_anchor_path);
            }
            return Err(DispatchOutboxError::Storage(format!(
                "falha ao renomear atomicamente WAL compactado para {}: {e}",
                self.path.display()
            )));
        }
        sync_parent_dir(&self.path)?;

        // Atualiza invariantes em memória imediatamente após o rename do WAL para impedir
        // dessincronização entre memória e disco caso ocorra falha em pontos posteriores.
        self.tail_chain_digest = compacted_digest;
        self.bloom_filter = build_outbox_bloom_filter(&self.entries);
        self.wal_record_count = self.entries.len();
        self.obsolete_records = 0;

        // Fase 3: promoção atômica de `<wal>.anchor.pending.json` para `<wal>.anchor.json`
        // (que também limpa `compaction_epoch_candidate` atomicamente).
        if compacted_anchor.is_some() {
            invoke_wal_fault_hook(
                self.fault_hook.as_ref(),
                OutboxWalFaultPoint::CompactionBeforeAnchorCommit,
            )?;
            fs::rename(&pending_anchor_path, &anchor_path).map_err(|e| {
                DispatchOutboxError::Storage(format!(
                    "falha ao promover atomicamente sidecar pendente de âncora '{}' para '{}': {e}",
                    pending_anchor_path.display(),
                    anchor_path.display()
                ))
            })?;
            sync_parent_dir(&anchor_path)?;
        }

        self.file = Some(self.open_append_file()?);
        invoke_wal_fault_hook(
            self.fault_hook.as_ref(),
            OutboxWalFaultPoint::CompactionAfterRename,
        )?;
        Ok(())
    }
}

/// Implementação durável em arquivo do [`DurableDispatchOutbox`] apoiada por um
/// actor dedicado append-only (NDJSON/WAL) em thread OS separada com descritor de
/// arquivo persistente, persistência `O(1)` por transição, compactação periódica
/// atômica e recarga retrocompatível fail-closed pós-crash.
#[derive(Debug)]
pub struct FileDurableDispatchOutbox {
    path: PathBuf,
    sender: tokio::sync::mpsc::Sender<OutboxActorCommand>,
}

impl FileDurableDispatchOutbox {
    /// Abre (ou inicializa) um outbox durável no caminho especificado sob o perfil padrão
    /// [`DurabilityProfile::SingleNodeDev`], validando em modo fail-closed todas as entradas
    /// persistidas anteriormente (formato WAL NDJSON ou snapshot JSON legado) e iniciando o
    /// actor dedicado de persistência.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DispatchOutboxError> {
        Self::open_with_compaction_and_profile(
            path,
            OutboxWalCompactionConfig::default(),
            DurabilityProfile::SingleNodeDev,
        )
    }

    /// Abre (ou inicializa) um outbox durável validando explicitamente [`DurabilityProfile`].
    ///
    /// Falha fechado quando `profile` é [`DurabilityProfile::ReplicatedControlPlane`],
    /// rejeitando `WAL_fsync_local` isolado para a classe de falha `F3`.
    pub fn open_with_profile(
        path: impl AsRef<Path>,
        profile: DurabilityProfile,
    ) -> Result<Self, DispatchOutboxError> {
        Self::open_with_compaction_and_profile(path, OutboxWalCompactionConfig::default(), profile)
    }

    /// Abre (ou inicializa) um outbox durável com política explícita de compactação
    /// periódica do WAL append-only sob [`DurabilityProfile::SingleNodeDev`].
    pub fn open_with_compaction(
        path: impl AsRef<Path>,
        compaction_config: OutboxWalCompactionConfig,
    ) -> Result<Self, DispatchOutboxError> {
        Self::open_with_compaction_profile_and_fault_hook(
            path,
            compaction_config,
            DurabilityProfile::SingleNodeDev,
            None,
        )
    }

    /// Abre (ou inicializa) um outbox durável com política explícita de compactação
    /// periódica e validação fail-closed de [`DurabilityProfile`].
    pub fn open_with_compaction_and_profile(
        path: impl AsRef<Path>,
        compaction_config: OutboxWalCompactionConfig,
        profile: DurabilityProfile,
    ) -> Result<Self, DispatchOutboxError> {
        Self::open_with_compaction_profile_and_fault_hook(path, compaction_config, profile, None)
    }

    /// Abre (ou inicializa) um outbox durável com política explícita de compactação
    /// e hook determinístico opcional para injeção de falha em recovery e compactação.
    pub fn open_with_compaction_and_fault_hook(
        path: impl AsRef<Path>,
        compaction_config: OutboxWalCompactionConfig,
        fault_hook: Option<OutboxWalFaultHook>,
    ) -> Result<Self, DispatchOutboxError> {
        Self::open_with_compaction_profile_and_fault_hook(
            path,
            compaction_config,
            DurabilityProfile::SingleNodeDev,
            fault_hook,
        )
    }

    /// Abre (ou inicializa) um outbox durável com política explícita de compactação,
    /// validação fail-closed de [`DurabilityProfile`] e hook determinístico opcional
    /// para injeção de falha em recovery e compactação.
    ///
    /// Política fail-closed de âncora da cauda (`DB-T02`):
    /// - Se `loaded.format == OutboxStorageFormat::AppendOnlyWal && loaded.wal_record_count > 0`,
    ///   a ausência do sidecar [`OutboxWalTailAnchor::sidecar_path`] **DEVE** falhar fechado com
    ///   [`DispatchOutboxError::Storage`] contendo `FAIL_CLOSED` e [`ERR_WAL_TAIL_SUPPRESSION`].
    /// - Sempre que o sidecar existir em disco, a abertura valida a continuidade da cauda do WAL
    ///   via [`verify_outbox_wal_tail_continuity`] e falha fechado com [`ERR_WAL_TAIL_SUPPRESSION`]
    ///   em caso de supressão silenciosa ou adulteração.
    /// - Arquivos inexistentes/vazios (`OutboxStorageFormat::Empty`) ou snapshots legados
    ///   (`OutboxStorageFormat::LegacyJsonSnapshot`) sem sidecar continuam permitidos até o
    ///   upgrade atômico que gera o WAL e o sidecar.
    pub fn open_with_compaction_profile_and_fault_hook(
        path: impl AsRef<Path>,
        compaction_config: OutboxWalCompactionConfig,
        profile: DurabilityProfile,
        fault_hook: Option<OutboxWalFaultHook>,
    ) -> Result<Self, DispatchOutboxError> {
        profile
            .validate_local_wal_for_f3("FileDurableDispatchOutbox")
            .map_err(|e| DispatchOutboxError::Storage(e.to_string()))?;
        let path = path.as_ref().to_path_buf();
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&path);
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&path);
        let anchor_result = if anchor_path.exists() {
            Some(load_outbox_wal_tail_anchor(&anchor_path))
        } else {
            None
        };
        let pending_anchor_result = if pending_anchor_path.exists() {
            Some(load_outbox_wal_tail_anchor(&pending_anchor_path))
        } else {
            None
        };
        let checkpoint_counts = [
            anchor_result
                .as_ref()
                .and_then(|res| res.as_ref().ok().map(|a| a.expected_wal_record_count)),
            anchor_result.as_ref().and_then(|res| {
                res.as_ref()
                    .ok()
                    .and_then(|a| a.compaction_epoch_candidate.as_deref())
                    .map(|c| c.expected_wal_record_count)
            }),
            pending_anchor_result
                .as_ref()
                .and_then(|res| res.as_ref().ok().map(|a| a.expected_wal_record_count)),
        ];
        // Passagem única streaming O(W): decodifica entradas, calcula digest encadeado da cauda
        // e captura checkpoints de prefixo sem reler o WAL.
        let loaded_with_checkpoints =
            load_outbox_file_with_checkpoints(&path, fault_hook.as_ref(), checkpoint_counts)?;
        let loaded = loaded_with_checkpoints.loaded;
        let primary_prefix_digest = loaded_with_checkpoints.prefix_digests[0];
        let candidate_prefix_digest = loaded_with_checkpoints.prefix_digests[1];
        let pending_prefix_digest = loaded_with_checkpoints.prefix_digests[2];

        let mut promote_pending_sidecar = false;
        let mut remove_orphan_pending_sidecar = false;
        let mut anchor_cleanup_to_persist: Option<OutboxWalTailAnchor> = None;

        if let Some(pending_res) = pending_anchor_result {
            let pending_anchor = pending_res?;
            if pending_anchor.compaction_epoch_candidate.is_some() {
                return Err(DispatchOutboxError::Storage(format!(
                    "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: compaction_epoch_candidate aninhado não é permitido em '{}'",
                    pending_anchor_path.display()
                )));
            }
            if verify_single_wal_tail_anchor(&path, &loaded, &pending_anchor, pending_prefix_digest)
                .is_ok()
            {
                // Reconciliação idempotente (RD-L3 / DB-T30): o WAL compactado já está no
                // caminho principal; conclui o rename pendente para `.anchor.json`.
                promote_pending_sidecar = true;
            } else if let Some(anchor_res) = anchor_result {
                let mut anchor = anchor_res?;
                let matched = verify_loaded_wal_tail_anchor(
                    &path,
                    &loaded,
                    &anchor,
                    primary_prefix_digest,
                    candidate_prefix_digest,
                )?;
                anchor_cleanup_to_persist = match matched {
                    MatchedWalAnchor::CompactionCandidate(mut promoted) => {
                        promoted.compaction_epoch_candidate = None;
                        Some(promoted)
                    }
                    MatchedWalAnchor::Primary if anchor.compaction_epoch_candidate.is_some() => {
                        anchor.compaction_epoch_candidate = None;
                        Some(anchor)
                    }
                    MatchedWalAnchor::Primary => None,
                };
                // Crash ocorreu antes do rename do WAL compactado: remove sidecar pendente órfão.
                remove_orphan_pending_sidecar = true;
            } else if loaded.format == OutboxStorageFormat::LegacyJsonSnapshot {
                // Crash ocorreu durante upgrade de snapshot legado antes do rename do WAL.
                remove_orphan_pending_sidecar = true;
            } else {
                return Err(DispatchOutboxError::Storage(format!(
                    "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: WAL '{}' não corresponde nem à âncora pendente '{}' nem à âncora confirmada '{}'",
                    path.display(),
                    pending_anchor_path.display(),
                    anchor_path.display()
                )));
            }
        } else {
            match (loaded.format, loaded.wal_record_count > 0, anchor_result) {
                (OutboxStorageFormat::AppendOnlyWal, true, None) => {
                    return Err(DispatchOutboxError::Storage(format!(
                        "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: sidecar de âncora da cauda '{}' ausente para WAL append-only não vazio '{}' ({} registros)",
                        anchor_path.display(),
                        path.display(),
                        loaded.wal_record_count
                    )));
                }
                (_, _, Some(anchor_res)) => {
                    let mut anchor = anchor_res?;
                    let matched = verify_loaded_wal_tail_anchor(
                        &path,
                        &loaded,
                        &anchor,
                        primary_prefix_digest,
                        candidate_prefix_digest,
                    )?;
                    anchor_cleanup_to_persist = match matched {
                        MatchedWalAnchor::CompactionCandidate(mut promoted) => {
                            promoted.compaction_epoch_candidate = None;
                            Some(promoted)
                        }
                        MatchedWalAnchor::Primary
                            if anchor.compaction_epoch_candidate.is_some() =>
                        {
                            anchor.compaction_epoch_candidate = None;
                            Some(anchor)
                        }
                        MatchedWalAnchor::Primary => None,
                    };
                }
                (OutboxStorageFormat::Empty | OutboxStorageFormat::LegacyJsonSnapshot, _, None)
                | (OutboxStorageFormat::AppendOnlyWal, false, None) => {}
            }
        }
        invoke_wal_fault_hook(
            fault_hook.as_ref(),
            OutboxWalFaultPoint::RecoveryBeforeReady,
        )?;
        if promote_pending_sidecar {
            fs::rename(&pending_anchor_path, &anchor_path).map_err(|e| {
                DispatchOutboxError::Storage(format!(
                    "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: falha ao promover sidecar pendente '{}' para '{}': {e}",
                    pending_anchor_path.display(),
                    anchor_path.display()
                ))
            })?;
            sync_parent_dir(&anchor_path)?;
        } else {
            if let Some(clean_anchor) = anchor_cleanup_to_persist {
                persist_outbox_wal_tail_anchor_atomic(&anchor_path, &clean_anchor)?;
            }
            if remove_orphan_pending_sidecar {
                fs::remove_file(&pending_anchor_path).map_err(|e| {
                    DispatchOutboxError::Storage(format!(
                        "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: falha ao remover sidecar pendente órfão '{}': {e}",
                        pending_anchor_path.display()
                    ))
                })?;
                sync_parent_dir(&pending_anchor_path)?;
            }
        }
        let initial_tail_chain_digest = loaded.tail_chain_digest;
        let (sender, receiver) = tokio::sync::mpsc::channel(OUTBOX_ACTOR_CHANNEL_CAPACITY);
        let actor = OutboxWalActor::new(
            path.clone(),
            loaded,
            initial_tail_chain_digest,
            compaction_config,
            fault_hook,
        );

        std::thread::Builder::new()
            .name("arkhe-outbox-wal".into())
            .spawn(move || actor.run(receiver))
            .map_err(|e| {
                DispatchOutboxError::Storage(format!(
                    "falha ao iniciar thread OS dedicada do actor WAL do outbox: {e}"
                ))
            })?;

        Ok(Self { path, sender })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Executa consulta diagnóstica de uma chave de idempotência pelo caminho de leitura
    /// protegido por [`ChecksummedBloomFilter`] no [`OutboxWalActor`], retornando o
    /// [`FilterLookupOutcome`] completo (incluindo fallback autoritativo em caso de
    /// [`ERR_DB_ASI_FILTER_CORRUPTION`]).
    pub async fn lookup_entry_with_filter_diagnostics(
        &self,
        idempotency_key: &str,
    ) -> Result<FilterLookupOutcome<DispatchOutboxEntry>, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        self.send_command(
            |reply| OutboxActorCommand::LookupEntryWithFilterDiagnostics {
                idempotency_key,
                reply,
            },
        )
        .await
    }

    /// Injeta determinísticamente corrupção de 1 bit no [`ChecksummedBloomFilter`]
    /// mantido pelo [`OutboxWalActor`] para a chave informada (sem recomputar o
    /// checksum BLAKE3), permitindo validar em testes consumidores a emissão de
    /// [`ERR_DB_ASI_FILTER_CORRUPTION`] com fallback autoritativo obrigatório (`DB-T14b`).
    pub async fn inject_bloom_filter_bit_corruption(
        &self,
        idempotency_key: &str,
    ) -> Result<usize, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        self.send_command(|reply| OutboxActorCommand::InjectBloomFilterBitCorruption {
            idempotency_key,
            reply,
        })
        .await
    }

    /// Satura determinísticamente os bits de sondagem de `idempotency_key` no
    /// [`ChecksummedBloomFilter`] mantido pelo [`OutboxWalActor`] (atualizando os
    /// checksums BLAKE3 dos blocos tocados) sem inserir a chave no armazenamento
    /// autoritativo, permitindo validar em testes consumidores o descarte de falso
    /// positivo sem leitura fantasma (`DB-T14`).
    pub async fn saturate_bloom_filter_for_key(
        &self,
        idempotency_key: &str,
    ) -> Result<usize, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        self.send_command(|reply| OutboxActorCommand::SaturateBloomFilterForKey {
            idempotency_key,
            reply,
        })
        .await
    }

    /// Solicita compactação/truncamento explícito do WAL do outbox até
    /// `requested_truncate_seq`, acoplando a barreira fail-closed
    /// `min(checkpoint_seq, replication_ack_seq)` (`DB-T22` / [`ERR_UNSAFE_RECLAIM_SEQ`]).
    pub async fn compact_wal_bounded(
        &self,
        requested_truncate_seq: u64,
        checkpoint_seq: u64,
        replication_ack_seq: u64,
    ) -> Result<u64, DispatchOutboxError> {
        self.send_command(|reply| OutboxActorCommand::CompactWalBounded {
            requested_truncate_seq,
            checkpoint_seq,
            replication_ack_seq,
            reply,
        })
        .await
    }

    async fn send_command<T>(
        &self,
        build_cmd: impl FnOnce(
            tokio::sync::oneshot::Sender<Result<T, DispatchOutboxError>>,
        ) -> OutboxActorCommand,
    ) -> Result<T, DispatchOutboxError> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.sender.send(build_cmd(reply_tx)).await.map_err(|_| {
            DispatchOutboxError::Storage("actor de persistência do outbox indisponível".into())
        })?;
        reply_rx.await.map_err(|_| {
            DispatchOutboxError::Storage(
                "canal de resposta do actor de persistência do outbox encerrado".into(),
            )
        })?
    }
}

#[async_trait]
impl DurableDispatchOutbox for FileDurableDispatchOutbox {
    async fn begin_execute(
        &self,
        idempotency_key: &str,
        request: &ExternalProviderRequest,
    ) -> Result<OutboxReserveOutcome, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        let request = request.clone();
        self.send_command(|reply| OutboxActorCommand::BeginExecute {
            idempotency_key,
            request,
            reply,
        })
        .await
    }

    async fn mark_committed(
        &self,
        idempotency_key: &str,
        receipt: &ExternalProviderReceipt,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        let receipt = receipt.clone();
        self.send_command(|reply| OutboxActorCommand::MarkCommitted {
            idempotency_key,
            receipt,
            reply,
        })
        .await
    }

    async fn mark_reconciliation_required(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        let reason = reason.to_owned();
        self.send_command(|reply| OutboxActorCommand::MarkReconciliationRequired {
            idempotency_key,
            reason,
            reply,
        })
        .await
    }

    async fn mark_compensated(
        &self,
        idempotency_key: &str,
        reason: &str,
    ) -> Result<DispatchOutboxEntry, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        let reason = reason.to_owned();
        self.send_command(|reply| OutboxActorCommand::MarkCompensated {
            idempotency_key,
            reason,
            reply,
        })
        .await
    }

    async fn get_entry(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<DispatchOutboxEntry>, DispatchOutboxError> {
        let idempotency_key = idempotency_key.to_owned();
        self.send_command(|reply| OutboxActorCommand::GetEntry {
            idempotency_key,
            reply,
        })
        .await
    }

    async fn pending_reconciliation_count(&self) -> Result<usize, DispatchOutboxError> {
        self.send_command(|reply| OutboxActorCommand::PendingReconciliationCount { reply })
            .await
    }
}

#[async_trait]
impl PostCrashReconciliationSource for FileDurableDispatchOutbox {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        DurableDispatchOutbox::pending_reconciliation_count(self)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Adaptador que expõe qualquer [`DurableDispatchOutbox`] como [`PostCrashReconciliationSource`]
/// para acoplamento direto à barreira `/readyz` (`PostCrashReconciliationBarrier`).
pub struct OutboxReconciliationSource {
    outbox: Arc<dyn DurableDispatchOutbox>,
}

impl OutboxReconciliationSource {
    pub fn new(outbox: Arc<dyn DurableDispatchOutbox>) -> Self {
        Self { outbox }
    }
}

#[async_trait]
impl PostCrashReconciliationSource for OutboxReconciliationSource {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        self.outbox
            .pending_reconciliation_count()
            .await
            .map_err(|e| e.to_string())
    }
}

fn is_pre_dispatch_unconfigured_error(err: &str) -> bool {
    err.contains("external provider not configured")
}

/// Fail-closed default provider client used when no external provider is configured.
pub struct UnconfiguredProviderClient;

#[async_trait]
impl ExternalProviderClient for UnconfiguredProviderClient {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String> {
        Err(format!(
            "external provider not configured for intent_type={} operation_id={}",
            request.intent_type, request.operation_id
        ))
    }
}

/// Single HTTP provider endpoint configuration bound on the host runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpProviderEndpointConfig {
    pub provider_id: String,
    pub endpoint_url: String,
    pub bearer_token: String,
    #[serde(default = "default_provider_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_provider_timeout_secs() -> u64 {
    15
}

/// Host-side provider routing map (`intent_type` name or `"*"` -> HTTP endpoint config).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpExternalProviderConfig {
    pub providers: BTreeMap<String, HttpProviderEndpointConfig>,
}

#[derive(Debug, Deserialize)]
struct ProviderHttpResponse {
    receipt_id: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

use arkhe_runtime_client::http_egress::{
    build_hardened_http_client, read_http_body_bounded, validate_service_url_with_loopback,
    MAX_HTTP_RESPONSE_BYTES,
};

/// Direct HTTP external provider client sending `Idempotency-Key` derived from
/// `WorkIntent::operation_id()` and bearer credentials held on the host runtime.
pub struct HttpExternalProviderClient {
    config: HttpExternalProviderConfig,
    client: reqwest::Client,
}

impl HttpExternalProviderClient {
    /// Production constructor: enforces `https://`, non-empty provider IDs, and
    /// bearer tokens of at least 16 bytes.
    pub fn new(config: HttpExternalProviderConfig) -> Result<Self, String> {
        Self::new_with_loopback(config, false)
    }

    /// Construtor com controle explícito de `allow_loopback_http` utilizando o cliente HTTP endurecido.
    pub fn new_with_loopback(
        config: HttpExternalProviderConfig,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let client = build_hardened_http_client(None, "external provider")?;
        Self::new_with_client(config, client, allow_loopback_http)
    }

    /// Constructor accepting a custom `reqwest::Client` and explicit loopback HTTP
    /// allowance for local integration tests.
    pub fn new_with_client(
        config: HttpExternalProviderConfig,
        client: reqwest::Client,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        if config.providers.is_empty() {
            return Err(
                "external provider configuration must contain at least one provider".into(),
            );
        }
        for (action, ep) in &config.providers {
            if action.trim().is_empty() || ep.provider_id.trim().is_empty() {
                return Err(format!(
                    "invalid external provider configuration for action '{action}'"
                ));
            }
            if ep.timeout_secs == 0 || ep.timeout_secs > 120 {
                return Err(format!(
                    "external provider timeout_secs for action '{action}' must be between 1 and 120"
                ));
            }
            validate_service_url_with_loopback(&ep.endpoint_url, allow_loopback_http)
                .map_err(|e| format!("invalid endpoint_url for action '{action}': {e}"))?;
            if ep.bearer_token.trim().len() < 16 {
                return Err(format!(
                    "external provider bearer_token for action '{action}' must be at least 16 bytes"
                ));
            }
        }
        Ok(Self { config, client })
    }

    fn resolve_endpoint(&self, intent_type: &str) -> Option<&HttpProviderEndpointConfig> {
        self.config
            .providers
            .get(intent_type)
            .or_else(|| self.config.providers.get("*"))
    }
}

#[async_trait]
impl ExternalProviderClient for HttpExternalProviderClient {
    async fn dispatch(
        &self,
        request: &ExternalProviderRequest,
    ) -> Result<ExternalProviderReceipt, String> {
        let endpoint = self.resolve_endpoint(&request.intent_type).ok_or_else(|| {
            format!(
                "external provider not configured for intent_type={}",
                request.intent_type
            )
        })?;

        let req = self
            .client
            .post(&endpoint.endpoint_url)
            .timeout(Duration::from_secs(endpoint.timeout_secs))
            .bearer_auth(endpoint.bearer_token.trim())
            .header("Idempotency-Key", &request.idempotency_key)
            .json(request);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| {
            format!(
                "external provider '{}' transport/timeout error: {e}",
                endpoint.provider_id
            )
        })?;

        let status = resp.status();
        if !status.is_success() {
            return Err(format!(
                "external provider '{}' rejected execution: HTTP {status}",
                endpoint.provider_id
            ));
        }

        let body =
            read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, &endpoint.provider_id).await?;
        let parsed = serde_json::from_slice::<ProviderHttpResponse>(&body).map_err(|e| {
            format!(
                "invalid response JSON from external provider '{}': {e}",
                endpoint.provider_id
            )
        })?;
        if parsed.receipt_id.trim().is_empty() {
            return Err(format!(
                "external provider '{}' returned empty receipt_id",
                endpoint.provider_id
            ));
        }

        Ok(ExternalProviderReceipt {
            provider_id: endpoint.provider_id.clone(),
            receipt_id: parsed.receipt_id,
            status: parsed.status,
            raw: Value::Object(parsed.extra.into_iter().collect()),
        })
    }
}

fn load_provider_client_from_env_with_flag(
) -> Result<(Arc<dyn ExternalProviderClient>, bool), String> {
    let raw =
        if let Ok(path) = env::var("ARKHE_EXEC_PROVIDERS_PATH") {
            if !path.trim().is_empty() {
                Some(fs::read_to_string(&path).map_err(|e| {
                    format!("failed to read ARKHE_EXEC_PROVIDERS_PATH ({path}): {e}")
                })?)
            } else {
                None
            }
        } else if let Ok(inline) = env::var("ARKHE_EXEC_PROVIDERS_JSON") {
            if !inline.trim().is_empty() {
                Some(inline)
            } else {
                None
            }
        } else {
            None
        };

    let Some(raw) = raw else {
        return Ok((Arc::new(UnconfiguredProviderClient), false));
    };
    let config: HttpExternalProviderConfig = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid external provider configuration JSON: {e}"))?;
    let client = HttpExternalProviderClient::new(config)?;
    Ok((Arc::new(client), true))
}

/// Load external provider routing configuration from `ARKHE_EXEC_PROVIDERS_PATH`
/// or `ARKHE_EXEC_PROVIDERS_JSON`.
///
/// When neither variable is set, returns [`UnconfiguredProviderClient`] so all
/// execution attempts fail closed until a provider is explicitly configured.
pub fn load_provider_client_from_env() -> Result<Arc<dyn ExternalProviderClient>, String> {
    load_provider_client_from_env_with_flag().map(|(client, _)| client)
}

/// Host-owned executor that couples `LiveDispatchPipeline` to `arkhe-exec-adapter`,
/// a [`DurableDispatchOutbox`], and a configured [`ExternalProviderClient`].
pub struct ExecAdapterCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    store: Arc<C>,
    registry: Registry,
    invariant_id: String,
    module_id: String,
    module_version: String,
    provider: Arc<dyn ExternalProviderClient>,
    outbox: Arc<dyn DurableDispatchOutbox>,
}

impl<C: EvidenceCommitter + Send + Sync + 'static> ExecAdapterCapabilityExecutor<C> {
    pub fn new(
        store: Arc<C>,
        registry: Registry,
        invariant_id: impl Into<String>,
        module_id: impl Into<String>,
        module_version: impl Into<String>,
    ) -> Self {
        Self {
            store,
            registry,
            invariant_id: invariant_id.into(),
            module_id: module_id.into(),
            module_version: module_version.into(),
            provider: Arc::new(UnconfiguredProviderClient),
            outbox: Arc::new(InMemoryDurableDispatchOutbox::new()),
        }
    }

    /// Attach a concrete external provider client to invoke after `arkhe_exec_adapter::admit`.
    pub fn with_provider(mut self, provider: Arc<dyn ExternalProviderClient>) -> Self {
        self.provider = provider;
        self
    }

    /// Acopla um [`DurableDispatchOutbox`] explícito (por exemplo, [`FileDurableDispatchOutbox`])
    /// para persistir `Prepare -> Execute` antes da chamada HTTP e marcar
    /// `RECONCILIATION_REQUIRED` em caso de timeout ou erro ambíguo.
    pub fn with_outbox(mut self, outbox: Arc<dyn DurableDispatchOutbox>) -> Self {
        self.outbox = outbox;
        self
    }

    /// Retorna referência ao [`DurableDispatchOutbox`] acoplado a este executor.
    pub fn outbox(&self) -> &Arc<dyn DurableDispatchOutbox> {
        &self.outbox
    }

    /// Retorna uma fonte [`PostCrashReconciliationSource`] acoplada ao outbox durável
    /// deste executor para integração direta à barreira `/readyz`.
    pub fn reconciliation_source(&self) -> Arc<dyn PostCrashReconciliationSource> {
        Arc::new(OutboxReconciliationSource::new(Arc::clone(&self.outbox)))
    }

    /// Default host executor configured with `NoDirectIdentifier` deterministic invariant
    /// and a fail-closed [`UnconfiguredProviderClient`].
    pub fn default_with_store(store: Arc<C>) -> Self {
        Self::new(
            store,
            Registry::new().with(Box::new(NoDirectIdentifier)),
            "invariant.no-direct-identifier",
            "arkhe-exec-adapter-host",
            env!("CARGO_PKG_VERSION"),
        )
    }

    /// Local evidence-only host executor alias for [`Self::default_with_store`].
    pub fn local_evidence_only_with_store(store: Arc<C>) -> Self {
        Self::default_with_store(store)
    }

    /// Constrói o executor padrão do host conectado aos provedores externos carregados de
    /// `ARKHE_EXEC_PROVIDERS_PATH` ou `ARKHE_EXEC_PROVIDERS_JSON` (falhando fechado no despacho
    /// se não configurado), exigindo `ARKHE_EXEC_OUTBOX_PATH` durável em modo fail-closed
    /// sempre que houver provedor HTTP externo configurado e validando `ARKHE_DURABILITY_PROFILE`.
    pub fn from_env_with_store(store: Arc<C>) -> Result<Self, String> {
        let durability_profile = DurabilityProfile::from_env().map_err(|e| e.to_string())?;
        let (provider, has_http_provider) = load_provider_client_from_env_with_flag()?;
        let mut executor = Self::default_with_store(store).with_provider(provider);
        let outbox_path = env::var("ARKHE_EXEC_OUTBOX_PATH")
            .ok()
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        match outbox_path {
            Some(path) => {
                let outbox =
                    FileDurableDispatchOutbox::open_with_profile(&path, durability_profile)
                        .map_err(|e| format!("falha ao abrir ARKHE_EXEC_OUTBOX_PATH: {e}"))?;
                executor = executor.with_outbox(Arc::new(outbox));
            }
            None if has_http_provider => {
                return Err(
                    "FAIL_CLOSED: ARKHE_EXEC_OUTBOX_PATH é obrigatório quando provedores HTTP externos estão configurados"
                        .into(),
                );
            }
            None => {}
        }
        Ok(executor)
    }

    /// Returns the default `InvariantProfile` matching [`Self::default_with_store`].
    pub fn default_profile() -> InvariantProfile {
        InvariantProfile {
            policy_id: "exec-adapter-canonical-v1".into(),
            version: 1,
            allowed: vec![(
                arkhe_core::work::WorkIntentType::Publish,
                "invariant.no-direct-identifier".into(),
            )],
        }
    }
}

#[async_trait]
impl<C: EvidenceCommitter + Send + Sync + 'static> AsyncCapabilityExecutor
    for ExecAdapterCapabilityExecutor<C>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        if classify(&intent.intent_type) == Classification::Protected {
            return Err(format!(
                "FAIL_CLOSED: ExecAdapterCapabilityExecutor é restrito à admissão de artefatos locais; intenção protegida {:?} deve ser encaminhada via fila isolada do broker",
                intent.intent_type
            ));
        }

        let intent_digest = intent.digest();
        let operation_id_hex = deterministic_idempotency_key(intent);
        let idempotency_key = operation_id_hex.clone();

        // Fail-closed: bloqueia reenvio duplicado antes mesmo de readmitir artefatos
        // se a operação já estiver em Execute, RECONCILIATION_REQUIRED ou Compensate,
        // e retorna replay idempotente quando já confirmada em Commit.
        if let Some(existing) = self
            .outbox
            .get_entry(&idempotency_key)
            .await
            .map_err(|e| e.to_string())?
        {
            if existing.request.intent_digest != intent_digest.to_hex() {
                return Err(DispatchOutboxError::ConflictingRequest {
                    idempotency_key,
                    expected: existing.request.intent_digest,
                    actual: intent_digest.to_hex(),
                }
                .to_string());
            }
            match existing.state {
                EffectLedgerState::Commit => {
                    let provider_receipt = existing.receipt.ok_or_else(|| {
                        format!(
                            "FAIL_CLOSED: entrada Commit sem recibo persistido no outbox (idempotency_key={idempotency_key})"
                        )
                    })?;
                    return encode_local_execution_receipt(&existing.request, &provider_receipt);
                }
                EffectLedgerState::Execute | EffectLedgerState::ReconciliationRequired => {
                    let reason = existing.reason.unwrap_or_else(|| {
                        "despacho anterior em voo ou sem confirmação definitiva".to_owned()
                    });
                    return Err(DispatchOutboxError::ReconciliationRequired {
                        idempotency_key,
                        state: existing.state,
                        reason,
                    }
                    .to_string());
                }
                EffectLedgerState::Compensate => {
                    let reason = existing
                        .reason
                        .unwrap_or_else(|| "operação compensada".to_owned());
                    return Err(DispatchOutboxError::Compensated {
                        idempotency_key,
                        reason,
                    }
                    .to_string());
                }
                EffectLedgerState::Prepare => {}
            }
        }

        let intent_type_str = format!("{:?}", intent.intent_type);
        let artifact = serde_json::to_vec(&json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id_hex,
            "intent_type": intent_type_str,
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
        }))
        .map_err(|e| format!("falha ao serializar artefato de execução local: {e}"))?;

        let spec = TaskSpec {
            requested_by: intent.requested_by.clone(),
            intent_type: intent.intent_type.clone(),
            target: intent.target,
            invariant_id: self.invariant_id.clone(),
            request_key: intent.request_identity.0 .0.to_vec(),
            claimed_created_at: intent.claimed_created_at,
        };
        let run = RunReport {
            module_id: self.module_id.clone(),
            module_version: self.module_version.clone(),
            execution_id: format!("exec-{operation_id_hex}"),
            output: artifact,
        };

        let admission = admit(&spec, &run, &self.registry, self.store.as_ref())
            .await
            .map_err(|e| format!("exec-adapter rejeitou execução local: {}", e.reason()))?;

        let provider_request = ExternalProviderRequest {
            intent_digest: intent_digest.to_hex(),
            operation_id: operation_id_hex.clone(),
            idempotency_key: idempotency_key.clone(),
            requested_by: intent.requested_by.clone(),
            intent_type: intent_type_str,
            target: intent.target.to_hex(),
            parameters_digest: intent.parameters_digest.to_hex(),
            analysis_digest: admission.analysis_hash().to_hex(),
            source_digest: admission.source.to_hex(),
            output_digest: admission.output.to_hex(),
            invariant_id: self.invariant_id.clone(),
            module_id: self.module_id.clone(),
        };

        let provider_receipt = match self
            .outbox
            .begin_execute(&idempotency_key, &provider_request)
            .await
            .map_err(|e| e.to_string())?
        {
            OutboxReserveOutcome::AlreadyCommitted(entry) => {
                let receipt = entry.receipt.ok_or_else(|| {
                    format!(
                        "FAIL_CLOSED: entrada Commit sem recibo persistido no outbox (idempotency_key={idempotency_key})"
                    )
                })?;
                return encode_local_execution_receipt(&entry.request, &receipt);
            }
            OutboxReserveOutcome::ExecuteAcquired(_) => {
                match self.provider.dispatch(&provider_request).await {
                    Ok(receipt) => {
                        self.outbox
                            .mark_committed(&idempotency_key, &receipt)
                            .await
                            .map_err(|e| {
                                format!(
                                    "FAIL_CLOSED: falha ao confirmar Commit no outbox durável após resposta do provedor (idempotency_key={idempotency_key}): {e}"
                                )
                            })?;
                        receipt
                    }
                    Err(err) => {
                        if is_pre_dispatch_unconfigured_error(&err) {
                            let _ = self.outbox.mark_compensated(&idempotency_key, &err).await;
                            return Err(err);
                        }
                        let reason = format!("{DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED}: {err}");
                        self.outbox
                            .mark_reconciliation_required(&idempotency_key, &reason)
                            .await
                            .map_err(|outbox_err| {
                                format!(
                                    "FAIL_CLOSED: falha ao registrar RECONCILIATION_REQUIRED no outbox durável (idempotency_key={idempotency_key}): {outbox_err}; erro original: {err}"
                                )
                            })?;
                        return Err(format!(
                            "FAIL_CLOSED: {DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED} (idempotency_key={idempotency_key}): {err}"
                        ));
                    }
                }
            }
        };

        encode_local_execution_receipt(&provider_request, &provider_receipt)
    }
}

fn encode_local_execution_receipt(
    provider_request: &ExternalProviderRequest,
    provider_receipt: &ExternalProviderReceipt,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&json!({
        "execution_mode": "local_artifact_admission",
        "intent_digest": provider_request.intent_digest,
        "operation_id": provider_request.operation_id,
        "idempotency_key": provider_request.idempotency_key,
        "analysis_digest": provider_request.analysis_digest,
        "source_digest": provider_request.source_digest,
        "output_digest": provider_request.output_digest,
        "invariant_id": provider_request.invariant_id,
        "module_id": provider_request.module_id,
        "provider_id": provider_receipt.provider_id,
        "provider_receipt_id": provider_receipt.receipt_id,
        "provider_status": provider_receipt.status,
        "provider_receipt": provider_receipt.raw,
    }))
    .map_err(|e| format!("falha ao codificar recibo de execução local: {e}"))
}

/// Fenced broker enqueue executor for external/protected effects.
///
/// Holds ZERO provider credentials and ZERO broker signing keys: it solely writes
/// a deterministic [`FencedDispatchJob`] into the PostgreSQL broker queue
/// (`PgBrokerDispatchEnqueue`) to be leased and executed by the isolated
/// `arkhe-broker-daemon`.
pub struct FencedBrokerDispatchExecutor {
    queue: Arc<dyn BrokerDispatchEnqueue>,
    tenant_id: String,
    policy: PolicyBinding,
    required_channels: Vec<String>,
}

impl FencedBrokerDispatchExecutor {
    pub fn new(
        queue: Arc<dyn BrokerDispatchEnqueue>,
        tenant_id: impl Into<String>,
        policy: PolicyBinding,
        required_channels: Vec<String>,
    ) -> Self {
        Self {
            queue,
            tenant_id: tenant_id.into(),
            policy,
            required_channels,
        }
    }

    pub fn action_for_intent(intent: &WorkIntent) -> String {
        format!("{:?}", intent.intent_type)
    }
}

#[async_trait]
impl AsyncCapabilityExecutor for FencedBrokerDispatchExecutor {
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let action = Self::action_for_intent(intent);
        let scope = self.policy.policy_id.clone();
        let authorization_ref = Digest32::blake3(
            b"AKG:RUNTIME:FENCED_DISPATCH_AUTH:v1\0",
            format!(
                "{}:{}:{}:{}",
                self.tenant_id,
                intent.requested_by,
                operation_id.to_hex(),
                self.policy.policy_digest.to_hex()
            )
            .as_bytes(),
        );
        let payload = json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "intent_type": action,
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
            "claimed_created_at": intent.claimed_created_at,
        });
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            &self.tenant_id,
            &intent.requested_by,
            operation_id,
            self.policy.policy_digest,
            authorization_ref,
            &action,
            &scope,
            &self.required_channels,
            &payload,
        );
        let job = FencedDispatchJob {
            tenant_id: self.tenant_id.clone(),
            requested_by: intent.requested_by.clone(),
            operation_id,
            policy_digest: self.policy.policy_digest,
            authorization_ref,
            action,
            scope,
            required_channels: self.required_channels.clone(),
            payload,
            admission_digest,
            closed_mandate: None,
            authenticated_nonce: None,
            agi_protocol_envelope: None,
        };
        let enqueued = self.queue.enqueue(&job).await.map_err(|e| {
            format!("FAIL_CLOSED: falha ao enfileirar intenção no broker isolado: {e}")
        })?;

        serde_json::to_vec(&json!({
            "execution_mode": "fenced_broker_enqueue",
            "intent_digest": intent_digest.to_hex(),
            "operation_id": enqueued.operation_id,
            "state": enqueued.state,
            "fence": enqueued.fence,
            "authorization_ref": enqueued.authorization_ref,
            "admission_digest": enqueued.admission_digest,
        }))
        .map_err(|e| format!("falha ao codificar recibo de enfileiramento do broker: {e}"))
    }
}

/// Composite executor that strictly separates local artifact admission from
/// external/protected effect dispatch:
/// - `Classification::Proposed` -> [`ExecAdapterCapabilityExecutor`] (local only)
/// - `Classification::Protected` -> [`FencedBrokerDispatchExecutor`] (fenced broker queue)
pub struct RoutedCapabilityExecutor<C: EvidenceCommitter + Send + Sync + 'static> {
    local_executor: ExecAdapterCapabilityExecutor<C>,
    broker_executor: FencedBrokerDispatchExecutor,
}

impl<C: EvidenceCommitter + Send + Sync + 'static> RoutedCapabilityExecutor<C> {
    pub fn new(
        local_executor: ExecAdapterCapabilityExecutor<C>,
        broker_executor: FencedBrokerDispatchExecutor,
    ) -> Self {
        Self {
            local_executor,
            broker_executor,
        }
    }
}

#[async_trait]
impl<C: EvidenceCommitter + Send + Sync + 'static> AsyncCapabilityExecutor
    for RoutedCapabilityExecutor<C>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        match classify(&intent.intent_type) {
            Classification::Protected => self.broker_executor.execute(intent).await,
            _ => self.local_executor.execute(intent).await,
        }
    }
}

/// Production runtime dispatch router:
/// - External effect intents (`is_external_effect_intent`) are enqueued as fenced
///   jobs into `PgBrokerDispatchEnqueue` for execution by the isolated `arkhe-broker-daemon`.
/// - Local non-external intents are admitted locally via `ExecAdapterCapabilityExecutor`.
///
/// Holds ZERO external provider credentials and ZERO broker signing keys.
pub struct BrokerRoutedCapabilityExecutor<
    C: EvidenceCommitter + Send + Sync + 'static,
    Q: BrokerDispatchEnqueue + Send + Sync + 'static,
> {
    tenant_id: String,
    policy: PolicyBinding,
    queue: Arc<Q>,
    local_executor: Arc<ExecAdapterCapabilityExecutor<C>>,
}

impl<
        C: EvidenceCommitter + Send + Sync + 'static,
        Q: BrokerDispatchEnqueue + Send + Sync + 'static,
    > BrokerRoutedCapabilityExecutor<C, Q>
{
    pub fn new(
        tenant_id: impl Into<String>,
        policy: PolicyBinding,
        queue: Arc<Q>,
        local_executor: Arc<ExecAdapterCapabilityExecutor<C>>,
    ) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            policy,
            queue,
            local_executor,
        }
    }
}

#[async_trait]
impl<
        C: EvidenceCommitter + Send + Sync + 'static,
        Q: BrokerDispatchEnqueue + Send + Sync + 'static,
    > AsyncCapabilityExecutor for BrokerRoutedCapabilityExecutor<C, Q>
{
    async fn execute(&self, intent: &WorkIntent) -> Result<Vec<u8>, String> {
        if !matches!(classify(&intent.intent_type), Classification::Protected) {
            return self.local_executor.execute(intent).await;
        }

        let intent_digest = intent.digest();
        let operation_id = intent.operation_id();
        let action = arkhe_kernel::intent_action_name(&intent.intent_type).to_owned();
        let scope = self.policy.policy_id.clone();
        let required_channels = vec!["Network".to_owned()];
        let payload = json!({
            "intent_digest": intent_digest.to_hex(),
            "operation_id": operation_id.to_hex(),
            "intent_type": format!("{:?}", intent.intent_type),
            "target": intent.target.to_hex(),
            "parameters_digest": intent.parameters_digest.to_hex(),
        });
        let authorization_ref = Digest32::blake3(
            b"AKG:RUNTIME:BROKER_ENQUEUE_AUTHZ:v1\0",
            &[
                intent_digest.0.as_slice(),
                self.policy.policy_digest.0.as_slice(),
            ]
            .concat(),
        );
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            &self.tenant_id,
            &intent.requested_by,
            operation_id,
            self.policy.policy_digest,
            authorization_ref,
            &action,
            &scope,
            &required_channels,
            &payload,
        );
        let job = FencedDispatchJob {
            tenant_id: self.tenant_id.clone(),
            requested_by: intent.requested_by.clone(),
            operation_id,
            policy_digest: self.policy.policy_digest,
            authorization_ref,
            action,
            scope,
            required_channels,
            payload,
            admission_digest,
            closed_mandate: None,
            authenticated_nonce: None,
            agi_protocol_envelope: None,
        };
        let enqueued = self.queue.enqueue(&job).await?;
        serde_json::to_vec(&json!({
            "dispatch_mode": "broker_enqueued",
            "operation_id": enqueued.operation_id,
            "state": enqueued.state,
            "fence": enqueued.fence,
            "authorization_ref": enqueued.authorization_ref,
            "admission_digest": enqueued.admission_digest,
        }))
        .map_err(|e| format!("failed to encode broker enqueue receipt: {e}"))
    }
}

/// Código de erro fail-closed emitido quando a guarda de continuidade detecta
/// truncamento silencioso ou supressão da cauda do WAL do outbox (`DB-T02`).
pub const ERR_WAL_TAIL_SUPPRESSION: &str = "ERR_WAL_TAIL_SUPPRESSION";

/// Âncora determinística da cauda do WAL NDJSON do [`FileDurableDispatchOutbox`].
///
/// Registra o comprimento esperado, a chave e o `fence` do último registro confirmado
/// e o digest BLAKE3 encadeado de todos os registros até a cauda, permitindo detectar
/// supressão silenciosa ou substituição de registros da cauda em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxWalTailAnchor {
    /// Quantidade mínima esperada de registros válidos no WAL.
    pub expected_wal_record_count: usize,
    /// `idempotency_key` do último registro confirmado na cauda do WAL.
    pub tail_idempotency_key: String,
    /// `fence` mínimo esperado para `tail_idempotency_key` após replay.
    pub tail_fence: u64,
    /// Digest BLAKE3 encadeado da sequência de registros até `expected_wal_record_count`.
    pub tail_chain_digest: String,
    /// Âncora candidata pré-registrada para a próxima época de compactação atômica.
    ///
    /// Gravada no sidecar `.anchor.json` antes do `rename` do WAL compactado e limpa
    /// imediatamente após o commit da nova âncora principal, permitindo recuperação
    /// idempotente fail-closed caso ocorra crash entre o `rename` e o commit da âncora.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction_epoch_candidate: Option<Box<OutboxWalTailAnchor>>,
}

impl OutboxWalTailAnchor {
    /// Retorna o caminho determinístico do arquivo sidecar de âncora da cauda
    /// associado ao arquivo WAL do [`FileDurableDispatchOutbox`] (`DB-T02`).
    pub fn sidecar_path(wal_path: &Path) -> PathBuf {
        let mut os = wal_path.as_os_str().to_os_string();
        os.push(".anchor.json");
        PathBuf::from(os)
    }

    /// Retorna o caminho determinístico do arquivo sidecar pendente de âncora
    /// (`<wal>.anchor.pending.json`) usado no protocolo de commit em 2 fases da
    /// compactação atômica (`RD-L3` / `DB-T30`).
    pub fn pending_sidecar_path(wal_path: &Path) -> PathBuf {
        let mut os = wal_path.as_os_str().to_os_string();
        os.push(".anchor.pending.json");
        PathBuf::from(os)
    }
}

fn wal_tail_genesis_digest() -> Digest32 {
    Digest32::blake3(b"ARKHE:DB_T02:OUTBOX_WAL_TAIL_GENESIS:v1\0", b"")
}

fn chain_wal_record_digest(prev: Digest32, trimmed_line: &str) -> Digest32 {
    let mut material = Vec::with_capacity(32 + trimmed_line.len());
    material.extend_from_slice(&prev.0);
    material.extend_from_slice(trimmed_line.as_bytes());
    Digest32::blake3(b"ARKHE:DB_T02:OUTBOX_WAL_TAIL_CHAIN:v1\0", &material)
}

/// Calcula a âncora criptográfica da cauda de um WAL NDJSON do outbox validado (`DB-T02`).
pub fn compute_outbox_wal_tail_anchor(
    raw: &str,
) -> Result<OutboxWalTailAnchor, DispatchOutboxError> {
    let loaded = load_outbox_entries_from_str(raw)?;
    if loaded.format != OutboxStorageFormat::AppendOnlyWal || loaded.wal_record_count == 0 {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: WAL append-only vazio ou ausente para cálculo de âncora da cauda"
        )));
    }
    let Some(tail_idempotency_key) = loaded.tail_idempotency_key else {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: chave da cauda ausente para WAL append-only não vazio"
        )));
    };
    let Some(tail_fence) = loaded.tail_fence else {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: fence da cauda ausente para WAL append-only não vazio"
        )));
    };
    Ok(OutboxWalTailAnchor {
        expected_wal_record_count: loaded.wal_record_count,
        tail_idempotency_key,
        tail_fence,
        tail_chain_digest: loaded.tail_chain_digest.to_hex(),
        compaction_epoch_candidate: None,
    })
}

enum MatchedWalAnchor {
    Primary,
    CompactionCandidate(OutboxWalTailAnchor),
}

fn verify_single_wal_tail_anchor(
    path: &Path,
    loaded: &LoadedOutbox,
    anchor: &OutboxWalTailAnchor,
    observed_prefix_digest: Option<Digest32>,
) -> Result<(), DispatchOutboxError> {
    if anchor.expected_wal_record_count == 0 {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: âncora de cauda inválida (expected_wal_record_count == 0)"
        )));
    }
    if loaded.format != OutboxStorageFormat::AppendOnlyWal
        || loaded.wal_record_count < anchor.expected_wal_record_count
    {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: supressão silenciosa na cauda do WAL detectada em '{}' (esperado >= {} registros, observado {})",
            path.display(),
            anchor.expected_wal_record_count,
            loaded.wal_record_count
        )));
    }

    match loaded.entries.get(&anchor.tail_idempotency_key) {
        Some(entry) if entry.fence >= anchor.tail_fence => {}
        Some(entry) => {
            return Err(DispatchOutboxError::Storage(format!(
                "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: regressão de fence na cauda do WAL para '{}' (esperado >= {}, observado {})",
                anchor.tail_idempotency_key, anchor.tail_fence, entry.fence
            )));
        }
        None => {
            return Err(DispatchOutboxError::Storage(format!(
                "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: registro de cauda '{}' ausente após replay do WAL",
                anchor.tail_idempotency_key
            )));
        }
    }

    let Some(prefix_digest) = observed_prefix_digest else {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: prefixo ancorado ausente no WAL '{}' para contagem esperada {}",
            path.display(),
            anchor.expected_wal_record_count
        )));
    };
    let actual_digest = prefix_digest.to_hex();
    if actual_digest != anchor.tail_chain_digest {
        return Err(DispatchOutboxError::Storage(format!(
            "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: divergência de digest encadeado na cauda do WAL (esperado {}, obtido {})",
            anchor.tail_chain_digest, actual_digest
        )));
    }

    Ok(())
}

fn verify_loaded_wal_tail_anchor(
    path: &Path,
    loaded: &LoadedOutbox,
    anchor: &OutboxWalTailAnchor,
    primary_prefix_digest: Option<Digest32>,
    candidate_prefix_digest: Option<Digest32>,
) -> Result<MatchedWalAnchor, DispatchOutboxError> {
    if let Some(candidate) = anchor.compaction_epoch_candidate.as_deref() {
        if candidate.compaction_epoch_candidate.is_some() {
            return Err(DispatchOutboxError::Storage(format!(
                "FAIL_CLOSED: {ERR_WAL_TAIL_SUPPRESSION}: compaction_epoch_candidate aninhado não é permitido em '{}'",
                path.display()
            )));
        }
    }

    match verify_single_wal_tail_anchor(path, loaded, anchor, primary_prefix_digest) {
        Ok(()) => Ok(MatchedWalAnchor::Primary),
        Err(primary_err) => {
            if let Some(candidate) = anchor.compaction_epoch_candidate.as_deref() {
                match verify_single_wal_tail_anchor(
                    path,
                    loaded,
                    candidate,
                    candidate_prefix_digest,
                ) {
                    Ok(()) => Ok(MatchedWalAnchor::CompactionCandidate(candidate.clone())),
                    Err(candidate_err) => Err(DispatchOutboxError::Storage(format!(
                        "{primary_err}; compaction_epoch_candidate também falhou ({candidate_err})"
                    ))),
                }
            } else {
                Err(primary_err)
            }
        }
    }
}

/// Verifica a continuidade da cauda do WAL do outbox em disco contra uma âncora conhecida (`DB-T02`)
/// em passagem única streaming `O(W)`.
///
/// Falha fechado com [`ERR_WAL_TAIL_SUPPRESSION`] caso o último registro (ou qualquer prefixo
/// ancorado) tenha sido suprimido silenciosamente ou adulterado. Novos appends válidos após
/// a âncora continuam sendo aceitos normalmente. Quando `compaction_epoch_candidate` está
/// presente, aceita exclusivamente a âncora principal ou o candidato pré-registrado.
pub fn verify_outbox_wal_tail_continuity(
    path: &Path,
    anchor: &OutboxWalTailAnchor,
) -> Result<LoadedOutbox, DispatchOutboxError> {
    let primary_target_count = Some(anchor.expected_wal_record_count);
    let candidate_target_count = anchor
        .compaction_epoch_candidate
        .as_deref()
        .map(|c| c.expected_wal_record_count);
    let loaded_with_checkpoints = load_outbox_file_with_checkpoints(
        path,
        None,
        [primary_target_count, candidate_target_count, None],
    )?;
    verify_loaded_wal_tail_anchor(
        path,
        &loaded_with_checkpoints.loaded,
        anchor,
        loaded_with_checkpoints.prefix_digests[0],
        loaded_with_checkpoints.prefix_digests[1],
    )?;
    Ok(loaded_with_checkpoints.loaded)
}

/// Código de erro fail-closed emitido ao detectar corrupção de filtro probabilístico
/// (`DB-ASI-I14` / `DB-T14b`).
pub const ERR_DB_ASI_FILTER_CORRUPTION: &str = "ERR_DB_ASI_FILTER_CORRUPTION";

/// Erro determinístico retornado quando o checksum BLAKE3 de um filtro probabilístico
/// diverge do vetor de bits em memória (`DB-ASI-I14`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterCorruptionError {
    pub code: &'static str,
    pub expected_checksum: String,
    pub actual_checksum: String,
}

impl std::fmt::Display for FilterCorruptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FAIL_CLOSED: {}: checksum do filtro probabilístico divergente (esperado {}, obtido {})",
            self.code, self.expected_checksum, self.actual_checksum
        )
    }
}

impl std::error::Error for FilterCorruptionError {}

/// Resultado de consulta protegida por filtro probabilístico com fallback autoritativo (`DB-T14b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FilterLookupOutcome<V> {
    /// Filtro íntegro indicou presença e o storage autoritativo confirmou o registro.
    AuthoritativeHit(V),
    /// Filtro íntegro descartou presença sem necessidade de leitura autoritativa.
    ConfirmedAbsent,
    /// Filtro íntegro produziu falso positivo e o storage autoritativo confirmou ausência.
    FalsePositiveCleared,
    /// Corrupção no filtro detectada via checksum; fallback autoritativo executado obrigatoriamente.
    CorruptionDetectedFallback {
        error: FilterCorruptionError,
        authoritative_value: Option<V>,
    },
}

/// Filtro Bloom protegido por checksums BLAKE3 por bloco fixo de [`Self::BLOCK_BYTES`] bytes
/// com detecção fail-closed de corrupção e fallback autoritativo obrigatório (`DB-ASI-I14` / `DB-T14b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksummedBloomFilter {
    bit_len: usize,
    hash_count: u8,
    bits: Vec<u8>,
    block_checksums: Vec<Digest32>,
}

impl ChecksummedBloomFilter {
    /// Tamanho fixo de cada bloco de bits protegido por checksum BLAKE3 independente (64 bytes = 512 bits).
    pub const BLOCK_BYTES: usize = 64;

    fn validate_params(bit_len: usize, hash_count: u8) -> Result<(), String> {
        if bit_len == 0 || !bit_len.is_multiple_of(8) {
            return Err(format!(
                "FAIL_CLOSED: {ERR_DB_ASI_FILTER_CORRUPTION}: bit_len ({bit_len}) deve ser múltiplo positivo de 8"
            ));
        }
        if hash_count == 0 {
            return Err(format!(
                "FAIL_CLOSED: {ERR_DB_ASI_FILTER_CORRUPTION}: hash_count deve ser >= 1"
            ));
        }
        Ok(())
    }

    /// Cria um novo filtro Bloom vazio com checksums BLAKE3 válidos por bloco.
    pub fn new(bit_len: usize, hash_count: u8) -> Result<Self, String> {
        Self::validate_params(bit_len, hash_count)?;
        let bits = vec![0u8; bit_len / 8];
        let block_checksums = Self::compute_all_block_checksums(bit_len, hash_count, &bits);
        Ok(Self {
            bit_len,
            hash_count,
            bits,
            block_checksums,
        })
    }

    /// Constrói um filtro Bloom em lote a partir de um iterador de chaves, particionando
    /// o vetor de bits em blocos fixos de [`Self::BLOCK_BYTES`] bytes protegidos por checksum BLAKE3
    /// computados uma única vez em `O(N)`.
    pub fn from_keys<'a, I>(bit_len: usize, hash_count: u8, keys: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = &'a str>,
    {
        Self::validate_params(bit_len, hash_count)?;
        let mut filter = Self {
            bit_len,
            hash_count,
            bits: vec![0u8; bit_len / 8],
            block_checksums: Vec::new(),
        };
        for key in keys {
            for pos in filter.probe_positions(key) {
                filter.bits[pos / 8] |= 1u8 << (pos % 8);
            }
        }
        filter.block_checksums =
            Self::compute_all_block_checksums(bit_len, hash_count, &filter.bits);
        Ok(filter)
    }

    /// Retorna a quantidade de blocos de até [`Self::BLOCK_BYTES`] bytes no vetor de bits.
    pub fn block_count(&self) -> usize {
        self.block_checksums.len()
    }

    fn block_range(bits_len: usize, block_idx: usize) -> (usize, usize) {
        let start = block_idx.saturating_mul(Self::BLOCK_BYTES);
        let end = start.saturating_add(Self::BLOCK_BYTES).min(bits_len);
        (start, end)
    }

    fn compute_block_checksum(
        bit_len: usize,
        hash_count: u8,
        block_idx: usize,
        block_bytes: &[u8],
    ) -> Digest32 {
        debug_assert!(block_bytes.len() <= Self::BLOCK_BYTES);
        let mut material = [0u8; 8 + 1 + 8 + Self::BLOCK_BYTES];
        material[0..8].copy_from_slice(&(bit_len as u64).to_le_bytes());
        material[8] = hash_count;
        material[9..17].copy_from_slice(&(block_idx as u64).to_le_bytes());
        let end = 17 + block_bytes.len();
        material[17..end].copy_from_slice(block_bytes);
        Digest32::blake3(
            b"ARKHE:DB_ASI_I14:BLOOM_BLOCK_CHECKSUM:v1\0",
            &material[..end],
        )
    }

    fn compute_all_block_checksums(bit_len: usize, hash_count: u8, bits: &[u8]) -> Vec<Digest32> {
        let block_count = bits.len().div_ceil(Self::BLOCK_BYTES);
        let mut checksums = Vec::with_capacity(block_count);
        for block_idx in 0..block_count {
            let (start, end) = Self::block_range(bits.len(), block_idx);
            checksums.push(Self::compute_block_checksum(
                bit_len,
                hash_count,
                block_idx,
                &bits[start..end],
            ));
        }
        checksums
    }

    /// Retorna os índices de bits determinísticos associados à chave.
    pub fn probe_positions(&self, key: &str) -> Vec<usize> {
        let mut positions = Vec::with_capacity(usize::from(self.hash_count));
        for round in 0..self.hash_count {
            let mut material = Vec::with_capacity(1 + key.len());
            material.push(round);
            material.extend_from_slice(key.as_bytes());
            let digest = Digest32::blake3(b"ARKHE:DB_ASI_I14:BLOOM_PROBE:v1\0", &material);
            let word = u64::from_le_bytes([
                digest.0[0],
                digest.0[1],
                digest.0[2],
                digest.0[3],
                digest.0[4],
                digest.0[5],
                digest.0[6],
                digest.0[7],
            ]);
            positions.push((word as usize) % self.bit_len);
        }
        positions
    }

    fn recompute_block_checksum(&mut self, block_idx: usize) {
        let (start, end) = Self::block_range(self.bits.len(), block_idx);
        self.block_checksums[block_idx] = Self::compute_block_checksum(
            self.bit_len,
            self.hash_count,
            block_idx,
            &self.bits[start..end],
        );
    }

    /// Insere uma chave no filtro e atualiza em `O(k * BLOCK_BYTES) = O(1)` apenas os
    /// `<= k` blocos tocados.
    pub fn insert(&mut self, key: &str) {
        let positions = self.probe_positions(key);
        for &pos in &positions {
            self.bits[pos / 8] |= 1u8 << (pos % 8);
        }
        for (idx, &pos) in positions.iter().enumerate() {
            let block_idx = (pos / 8) / Self::BLOCK_BYTES;
            let already_updated = positions[..idx]
                .iter()
                .any(|&prev_pos| (prev_pos / 8) / Self::BLOCK_BYTES == block_idx);
            if !already_updated {
                self.recompute_block_checksum(block_idx);
            }
        }
    }

    /// Verifica em `O(1)` a integridade de um único bloco de até [`Self::BLOCK_BYTES`] bytes
    /// contra seu checksum BLAKE3 armazenado.
    pub fn verify_block_integrity(&self, block_idx: usize) -> Result<(), FilterCorruptionError> {
        let Some(&expected) = self.block_checksums.get(block_idx) else {
            return Err(FilterCorruptionError {
                code: ERR_DB_ASI_FILTER_CORRUPTION,
                expected_checksum: format!("block[{block_idx}]:in_bounds"),
                actual_checksum: format!("block_count:{}", self.block_checksums.len()),
            });
        };
        let (start, end) = Self::block_range(self.bits.len(), block_idx);
        let actual = Self::compute_block_checksum(
            self.bit_len,
            self.hash_count,
            block_idx,
            &self.bits[start..end],
        );
        if actual != expected {
            return Err(FilterCorruptionError {
                code: ERR_DB_ASI_FILTER_CORRUPTION,
                expected_checksum: expected.to_hex(),
                actual_checksum: actual.to_hex(),
            });
        }
        Ok(())
    }

    /// Verifica a integridade completa de todos os blocos do vetor de bits para auditoria explícita.
    pub fn verify_integrity(&self) -> Result<(), FilterCorruptionError> {
        let expected_blocks = self.bits.len().div_ceil(Self::BLOCK_BYTES);
        if self.block_checksums.len() != expected_blocks {
            return Err(FilterCorruptionError {
                code: ERR_DB_ASI_FILTER_CORRUPTION,
                expected_checksum: format!("block_count:{expected_blocks}"),
                actual_checksum: format!("block_count:{}", self.block_checksums.len()),
            });
        }
        for block_idx in 0..expected_blocks {
            self.verify_block_integrity(block_idx)?;
        }
        Ok(())
    }

    /// Consulta o filtro em modo fail-closed em `O(k * BLOCK_BYTES) = O(1)`: verifica todos
    /// os `<= k` blocos sondados via [`Self::verify_block_integrity`] antes de responder
    /// qualquer negativo, rejeitando com [`ERR_DB_ASI_FILTER_CORRUPTION`] se qualquer bloco divergir.
    pub fn may_contain(&self, key: &str) -> Result<bool, FilterCorruptionError> {
        let positions = self.probe_positions(key);
        let mut all_set = true;
        for (idx, &pos) in positions.iter().enumerate() {
            let byte_idx = pos / 8;
            let block_idx = byte_idx / Self::BLOCK_BYTES;
            let already_verified = positions[..idx]
                .iter()
                .any(|&prev_pos| (prev_pos / 8) / Self::BLOCK_BYTES == block_idx);
            if !already_verified {
                self.verify_block_integrity(block_idx)?;
            }
            if (self.bits[byte_idx] & (1u8 << (pos % 8))) == 0 {
                all_set = false;
            }
        }
        Ok(all_set)
    }

    /// Inverte um bit específico sem atualizar o checksum para injeção determinística
    /// de corrupção (`DB-T14b`).
    pub fn flip_bit_without_rechecksum(&mut self, bit_index: usize) {
        let idx = bit_index % self.bit_len;
        self.bits[idx / 8] ^= 1u8 << (idx % 8);
    }

    /// Executa consulta combinando o filtro probabilístico com fallback autoritativo obrigatório.
    ///
    /// Nunca retorna falso negativo silencioso quando há corrupção de bits: ao detectar
    /// divergência de checksum, invoca `authoritative_lookup` imediatamente e retorna
    /// [`FilterLookupOutcome::CorruptionDetectedFallback`].
    pub fn lookup_with_authoritative_fallback<V, F>(
        &self,
        key: &str,
        authoritative_lookup: F,
    ) -> FilterLookupOutcome<V>
    where
        F: FnOnce(&str) -> Option<V>,
    {
        match self.may_contain(key) {
            Ok(false) => FilterLookupOutcome::ConfirmedAbsent,
            Ok(true) => match authoritative_lookup(key) {
                Some(value) => FilterLookupOutcome::AuthoritativeHit(value),
                None => FilterLookupOutcome::FalsePositiveCleared,
            },
            Err(error) => FilterLookupOutcome::CorruptionDetectedFallback {
                error,
                authoritative_value: authoritative_lookup(key),
            },
        }
    }
}

/// Código normativo fail-closed emitido ao detectar regressão de época, lag acima do
/// contrato ou divergência de prefixo/digest de log em réplica síncrona (`DB-T25` / `DB-ASI-I11` / `TM-DB-16`).
pub const ERR_DB_ASI_EPOCH_REGRESSION: &str = "ERR_DB_ASI_EPOCH_REGRESSION";

/// Estado autoritativo do líder primário no ponto de confirmação síncrona (`DB-T25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryLogState {
    pub protocol_epoch: u64,
    pub commit_seq: u64,
    /// Digest criptográfico canônico do prefixo do log WAL no primário.
    pub log_prefix_digest: Digest32,
}

/// Estado reportado por uma réplica candidata ao quórum síncrono (`DB-T25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncReplicaStatus {
    pub replica_id: String,
    pub protocol_epoch: u64,
    pub commit_seq: u64,
    /// Digest criptográfico do prefixo de log confirmado pela réplica.
    pub log_prefix_digest: Digest32,
}

/// Motivo determinístico de exclusão fail-closed de uma réplica do quórum síncrono (`DB-T25`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncReplicaExclusionReason {
    /// Época da réplica difere da época autoritativa do primário (regressão ou bifurcação).
    EpochMismatch {
        primary_epoch: u64,
        replica_epoch: u64,
    },
    /// Sequência da réplica está à frente do primário (histórico divergente).
    ReplicaAheadOfPrimary { primary_seq: u64, replica_seq: u64 },
    /// Lag `primary_seq - replica_seq` excede o limite contratual `max_allowed_lag`.
    LagExceedsContract { lag: u64, max_allowed_lag: u64 },
    /// Digest do prefixo de log da réplica diverge do prefixo autoritativo do primário.
    LogPrefixDivergence {
        expected_digest: Digest32,
        actual_digest: Digest32,
    },
}

/// Registro de réplica excluída da confirmação síncrona fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedSyncReplica {
    pub replica_id: String,
    pub reason: SyncReplicaExclusionReason,
}

/// Relatório determinístico de confirmação de quórum síncrono (`DB-T25` / `DB-ASI-I11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReplicaQuorumReport {
    pub accepted_replicas: Vec<String>,
    pub excluded_replicas: Vec<ExcludedSyncReplica>,
    pub required_quorum: usize,
}

/// Erro fail-closed de verificação de réplicas e quórum síncrono (`DB-T25` / `TM-DB-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncReplicaQuorumError {
    /// Contrato de entrada inválido (`protocol_epoch == 0`, `required_quorum == 0`,
    /// `replica_id` vazio ou duplicado).
    InvalidContract(String),
    /// Quórum síncrono não atingido após exclusão fail-closed de réplicas defasadas ou divergentes.
    QuorumNotMet {
        required_quorum: usize,
        accepted_replicas: Vec<String>,
        excluded_replicas: Vec<ExcludedSyncReplica>,
    },
}

impl std::fmt::Display for SyncReplicaQuorumError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidContract(reason) => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_EPOCH_REGRESSION}: contrato de quórum síncrono inválido: {reason}"
            ),
            Self::QuorumNotMet {
                required_quorum,
                accepted_replicas,
                excluded_replicas,
            } => write!(
                f,
                "FAIL_CLOSED: {ERR_DB_ASI_EPOCH_REGRESSION}: quórum síncrono insuficiente ({}/{required_quorum}) após exclusão fail-closed de {} réplica(s) defasada(s)/divergente(s)",
                accepted_replicas.len(),
                excluded_replicas.len()
            ),
        }
    }
}

impl std::error::Error for SyncReplicaQuorumError {}

/// Avalia se uma réplica síncrona atende ao contrato de época, lag máximo e igualdade
/// de prefixo/digest de log contra o primário (`DB-T25` / `DB-ASI-I11` / `TM-DB-16`).
pub fn verify_sync_replica_eligibility(
    primary: &PrimaryLogState,
    replica: &SyncReplicaStatus,
    max_allowed_lag: u64,
) -> Result<(), SyncReplicaExclusionReason> {
    if replica.protocol_epoch != primary.protocol_epoch {
        return Err(SyncReplicaExclusionReason::EpochMismatch {
            primary_epoch: primary.protocol_epoch,
            replica_epoch: replica.protocol_epoch,
        });
    }
    if replica.commit_seq > primary.commit_seq {
        return Err(SyncReplicaExclusionReason::ReplicaAheadOfPrimary {
            primary_seq: primary.commit_seq,
            replica_seq: replica.commit_seq,
        });
    }
    let lag = primary.commit_seq - replica.commit_seq;
    if lag > max_allowed_lag {
        return Err(SyncReplicaExclusionReason::LagExceedsContract {
            lag,
            max_allowed_lag,
        });
    }
    if replica.log_prefix_digest != primary.log_prefix_digest {
        return Err(SyncReplicaExclusionReason::LogPrefixDivergence {
            expected_digest: primary.log_prefix_digest,
            actual_digest: replica.log_prefix_digest,
        });
    }
    Ok(())
}

/// Valida um conjunto de réplicas candidatas contra o estado autoritativo do primário,
/// excluindo fail-closed toda réplica defasada ou com prefixo de log divergente e exigindo
/// ao menos `required_quorum` réplicas válidas distintas (`DB-T25` / `DB-ASI-I11` / `TM-DB-16`).
pub fn verify_sync_replica_quorum(
    primary: &PrimaryLogState,
    replicas: &[SyncReplicaStatus],
    max_allowed_lag: u64,
    required_quorum: usize,
) -> Result<SyncReplicaQuorumReport, SyncReplicaQuorumError> {
    if primary.protocol_epoch == 0 {
        return Err(SyncReplicaQuorumError::InvalidContract(
            "protocol_epoch do primário deve ser >= 1".into(),
        ));
    }
    if required_quorum == 0 {
        return Err(SyncReplicaQuorumError::InvalidContract(
            "required_quorum deve ser >= 1".into(),
        ));
    }

    let mut seen_replicas = std::collections::BTreeSet::new();
    let mut accepted_replicas = Vec::new();
    let mut excluded_replicas = Vec::new();

    for replica in replicas {
        if replica.replica_id.trim().is_empty() {
            return Err(SyncReplicaQuorumError::InvalidContract(
                "replica_id não pode ser vazio".into(),
            ));
        }
        if !seen_replicas.insert(replica.replica_id.clone()) {
            return Err(SyncReplicaQuorumError::InvalidContract(format!(
                "replica_id duplicado detectado no quórum síncrono: {}",
                replica.replica_id
            )));
        }
        match verify_sync_replica_eligibility(primary, replica, max_allowed_lag) {
            Ok(()) => accepted_replicas.push(replica.replica_id.clone()),
            Err(reason) => excluded_replicas.push(ExcludedSyncReplica {
                replica_id: replica.replica_id.clone(),
                reason,
            }),
        }
    }

    if accepted_replicas.len() < required_quorum {
        return Err(SyncReplicaQuorumError::QuorumNotMet {
            required_quorum,
            accepted_replicas,
            excluded_replicas,
        });
    }

    Ok(SyncReplicaQuorumReport {
        accepted_replicas,
        excluded_replicas,
        required_quorum,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use uuid::Uuid;

    fn sample_hex64(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn smuggling_sample_request(idempotency_key: &str) -> ExternalProviderRequest {
        ExternalProviderRequest {
            intent_digest: sample_hex64('a'),
            operation_id: idempotency_key.to_owned(),
            idempotency_key: idempotency_key.to_owned(),
            requested_by: "agent:test-smuggling".to_owned(),
            intent_type: "external_http_dispatch".to_owned(),
            target: "https://provider.example.invalid/dispatch".to_owned(),
            parameters_digest: sample_hex64('b'),
            analysis_digest: sample_hex64('c'),
            source_digest: sample_hex64('d'),
            output_digest: sample_hex64('e'),
            invariant_id: "no_direct_identifier".to_owned(),
            module_id: "exec_dispatch_test".to_owned(),
        }
    }

    fn smuggling_sample_receipt() -> ExternalProviderReceipt {
        ExternalProviderReceipt {
            provider_id: "provider-test".to_owned(),
            receipt_id: "rcpt-f01-001".to_owned(),
            status: Some("committed".to_owned()),
            raw: json!({ "provider_extra_nested": "allowed_inside_raw" }),
        }
    }

    struct TempTestDir(PathBuf);

    impl TempTestDir {
        fn new(prefix: &str) -> Self {
            let path = env::temp_dir().join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                Uuid::now_v7()
            ));
            fs::create_dir_all(&path).expect("diretório temporário deve ser criado");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Garante que todas as 5 estruturas persistidas do outbox/WAL rejeitam campos JSON
    /// desconhecidos em modo fail-closed (proteção anti-smuggling F0.1).
    #[tokio::test]
    async fn outbox_rejects_unknown_fields_in_wal_and_anchor_sidecar() {
        let dir = TempTestDir::new("arkhe-exec-dispatch-f01");
        let wal_path = dir.path().join("dispatch-outbox.wal");
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&wal_path);

        let idempotency_key = sample_hex64('1');
        let request = smuggling_sample_request(&idempotency_key);
        let receipt = smuggling_sample_receipt();

        {
            let outbox = FileDurableDispatchOutbox::open(&wal_path)
                .expect("abertura inicial do outbox deve suceder");
            let outcome = outbox
                .begin_execute(&idempotency_key, &request)
                .await
                .expect("transição Prepare -> Execute deve suceder");
            assert!(matches!(outcome, OutboxReserveOutcome::ExecuteAcquired(_)));
            outbox
                .mark_committed(&idempotency_key, &receipt)
                .await
                .expect("transição Execute -> Commit deve suceder");
        }

        // Controle positivo: WAL e sidecar intactos (incluindo campos arbitrários dentro de `raw`)
        // continuam sendo carregados normalmente.
        FileDurableDispatchOutbox::open(&wal_path)
            .expect("WAL e sidecar íntegros devem abrir sem erro");

        let original_wal =
            fs::read_to_string(&wal_path).expect("arquivo WAL deve ser legível em UTF-8");
        let original_anchor =
            fs::read_to_string(&anchor_path).expect("sidecar .anchor.json deve ser legível");
        let wal_lines: Vec<&str> = original_wal
            .lines()
            .filter(|l| !l.trim().is_empty())
            .collect();
        assert!(
            wal_lines.len() >= 2,
            "WAL deve conter ao menos os registros de Execute e Commit"
        );
        let commit_line = *wal_lines.last().expect("linha de Commit deve existir");

        // 1. OutboxWalRecord: campo desconhecido no topo do registro WAL.
        let mut smuggled_record: Value =
            serde_json::from_str(commit_line).expect("linha WAL deve ser JSON válido");
        smuggled_record
            .as_object_mut()
            .expect("registro WAL deve ser objeto JSON")
            .insert("smuggled_wal_field".to_owned(), json!(true));
        let err = serde_json::from_value::<OutboxWalRecord>(smuggled_record.clone())
            .expect_err("OutboxWalRecord deve rejeitar campo desconhecido");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em OutboxWalRecord, recebido: {err}"
        );
        let mutated_wal = format!(
            "{}\n{}\n",
            wal_lines[..wal_lines.len() - 1].join("\n"),
            serde_json::to_string(&smuggled_record).expect("serialização deve suceder")
        );
        let load_err = load_outbox_entries_from_str(&mutated_wal).expect_err(
            "load_outbox_entries_from_str deve rejeitar OutboxWalRecord com campo desconhecido",
        );
        assert!(
            load_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido no WAL, recebido: {load_err}"
        );

        // 2. DispatchOutboxEntry: campo desconhecido dentro de `entry`.
        let mut smuggled_entry_record: Value =
            serde_json::from_str(commit_line).expect("linha WAL deve ser JSON válido");
        smuggled_entry_record["entry"]
            .as_object_mut()
            .expect("entry deve ser objeto JSON")
            .insert("smuggled_entry_field".to_owned(), json!("injected"));
        let err =
            serde_json::from_value::<DispatchOutboxEntry>(smuggled_entry_record["entry"].clone())
                .expect_err("DispatchOutboxEntry deve rejeitar campo desconhecido");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em DispatchOutboxEntry, recebido: {err}"
        );
        let mutated_wal_entry = format!(
            "{}\n{}\n",
            wal_lines[..wal_lines.len() - 1].join("\n"),
            serde_json::to_string(&smuggled_entry_record).expect("serialização deve suceder")
        );
        let load_err = load_outbox_entries_from_str(&mutated_wal_entry).expect_err(
            "load_outbox_entries_from_str deve rejeitar DispatchOutboxEntry com campo desconhecido",
        );
        assert!(
            load_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em entry no WAL, recebido: {load_err}"
        );

        // 3. ExternalProviderRequest: campo desconhecido dentro de `entry.request`.
        let mut smuggled_req_record: Value =
            serde_json::from_str(commit_line).expect("linha WAL deve ser JSON válido");
        smuggled_req_record["entry"]["request"]
            .as_object_mut()
            .expect("request deve ser objeto JSON")
            .insert("smuggled_request_field".to_owned(), json!(42));
        let err = serde_json::from_value::<ExternalProviderRequest>(
            smuggled_req_record["entry"]["request"].clone(),
        )
        .expect_err("ExternalProviderRequest deve rejeitar campo desconhecido");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em ExternalProviderRequest, recebido: {err}"
        );
        let mutated_wal_req = format!(
            "{}\n{}\n",
            wal_lines[..wal_lines.len() - 1].join("\n"),
            serde_json::to_string(&smuggled_req_record).expect("serialização deve suceder")
        );
        let load_err = load_outbox_entries_from_str(&mutated_wal_req).expect_err(
            "load_outbox_entries_from_str deve rejeitar ExternalProviderRequest com campo desconhecido",
        );
        assert!(
            load_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em request no WAL, recebido: {load_err}"
        );

        // 4. ExternalProviderReceipt: campo desconhecido dentro de `entry.receipt`.
        let mut smuggled_rcpt_record: Value =
            serde_json::from_str(commit_line).expect("linha WAL deve ser JSON válido");
        smuggled_rcpt_record["entry"]["receipt"]
            .as_object_mut()
            .expect("receipt deve ser objeto JSON")
            .insert("smuggled_receipt_field".to_owned(), json!("forged"));
        let err = serde_json::from_value::<ExternalProviderReceipt>(
            smuggled_rcpt_record["entry"]["receipt"].clone(),
        )
        .expect_err("ExternalProviderReceipt deve rejeitar campo desconhecido");
        assert!(
            err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em ExternalProviderReceipt, recebido: {err}"
        );
        let mutated_wal_rcpt = format!(
            "{}\n{}\n",
            wal_lines[..wal_lines.len() - 1].join("\n"),
            serde_json::to_string(&smuggled_rcpt_record).expect("serialização deve suceder")
        );
        let load_err = load_outbox_entries_from_str(&mutated_wal_rcpt).expect_err(
            "load_outbox_entries_from_str deve rejeitar ExternalProviderReceipt com campo desconhecido",
        );
        assert!(
            load_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido em receipt no WAL, recebido: {load_err}"
        );

        // 5. OutboxWalTailAnchor: campo desconhecido no sidecar `.anchor.json` em disco.
        let mut smuggled_anchor: Value =
            serde_json::from_str(&original_anchor).expect("sidecar anchor deve ser JSON válido");
        smuggled_anchor
            .as_object_mut()
            .expect("anchor deve ser objeto JSON")
            .insert("smuggled_anchor_field".to_owned(), json!("bypass"));
        fs::write(
            &anchor_path,
            serde_json::to_vec_pretty(&smuggled_anchor).expect("serialização deve suceder"),
        )
        .expect("gravação do sidecar adulterado deve suceder");

        let open_err = match FileDurableDispatchOutbox::open(&wal_path) {
            Ok(_) => panic!(
                "FileDurableDispatchOutbox::open deve rejeitar sidecar .anchor.json com campo desconhecido"
            ),
            Err(err) => err,
        };
        assert!(
            open_err.to_string().contains("unknown field"),
            "erro esperado de campo desconhecido no sidecar .anchor.json, recebido: {open_err}"
        );
    }

    fn temp_wal_path(label: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "arkhe-exec-dispatch-{label}-{}-{}.wal.ndjson",
            std::process::id(),
            uuid::Uuid::now_v7()
        ))
    }

    fn sample_request(key: &str) -> ExternalProviderRequest {
        let digest = Digest32::blake3(b"ARKHE:TEST:REQ:v1\0", key.as_bytes()).to_hex();
        ExternalProviderRequest {
            intent_digest: digest.clone(),
            operation_id: key.to_owned(),
            idempotency_key: key.to_owned(),
            requested_by: "test-agent".to_owned(),
            intent_type: "SubmitArtifact".to_owned(),
            target: digest.clone(),
            parameters_digest: digest.clone(),
            analysis_digest: digest.clone(),
            source_digest: digest.clone(),
            output_digest: digest,
            invariant_id: "no_direct_identifier".to_owned(),
            module_id: "exec_dispatch_tests".to_owned(),
        }
    }

    fn sample_receipt(key: &str) -> ExternalProviderReceipt {
        ExternalProviderReceipt {
            provider_id: "mock-provider".to_owned(),
            receipt_id: format!("rcpt-{key}"),
            status: Some("committed".to_owned()),
            raw: json!({ "ok": true, "key": key }),
        }
    }

    fn single_shot_fault(
        target: OutboxWalFaultPoint,
        reason: &'static str,
    ) -> (OutboxWalFaultHook, Arc<Mutex<Vec<OutboxWalFaultPoint>>>) {
        let fired = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = Arc::clone(&hits);
        let hook: OutboxWalFaultHook = Arc::new(move |point| {
            if point == target && !fired.swap(true, Ordering::SeqCst) {
                hits_clone.lock().unwrap().push(point);
                return Err(reason.to_owned());
            }
            Ok(())
        });
        (hook, hits)
    }

    #[tokio::test]
    async fn outbox_recovers_idempotently_after_crash_between_compaction_rename_and_anchor_commit()
    {
        let wal_path = temp_wal_path("crash-before-anchor-commit");
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&wal_path);
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&wal_path);
        let compaction = OutboxWalCompactionConfig {
            min_obsolete_records: 2,
        };

        let (fault_hook, fault_hits) = single_shot_fault(
            OutboxWalFaultPoint::CompactionBeforeAnchorCommit,
            "crash simulado entre rename do WAL compactado e promoção da âncora final",
        );

        let outbox = FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
            &wal_path,
            compaction,
            DurabilityProfile::SingleNodeDev,
            Some(fault_hook),
        )
        .expect("abertura inicial do outbox durável deve suceder");

        let key_1 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"k1").to_hex();
        let key_2 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"k2").to_hex();
        let req_1 = sample_request(&key_1);
        let req_2 = sample_request(&key_2);

        outbox
            .begin_execute(&key_1, &req_1)
            .await
            .expect("begin_execute key_1 deve suceder");
        outbox
            .mark_committed(&key_1, &sample_receipt(&key_1))
            .await
            .expect("mark_committed key_1 deve suceder");
        outbox
            .begin_execute(&key_2, &req_2)
            .await
            .expect("begin_execute key_2 deve suceder");

        // Esta transição gera o 2º registro obsoleto e aciona compact_atomic(),
        // falhando exatamente entre o rename do WAL compactado e a promoção da âncora final.
        let err = outbox
            .mark_committed(&key_2, &sample_receipt(&key_2))
            .await
            .expect_err("CompactionBeforeAnchorCommit deve falhar fechado antes da promoção");
        assert!(
            matches!(err, DispatchOutboxError::Storage(ref msg) if msg.contains("CompactionBeforeAnchorCommit")),
            "esperado erro CompactionBeforeAnchorCommit, obtido: {err:?}"
        );
        assert_eq!(
            *fault_hits.lock().unwrap(),
            vec![OutboxWalFaultPoint::CompactionBeforeAnchorCommit]
        );
        drop(outbox);

        // Estado pós-crash em disco: WAL já compactado (2 registros), .anchor.json ainda com 4
        // registros pré-compactação + compaction_epoch_candidate pré-registrado, e
        // .anchor.pending.json presente com a âncora compactada.
        assert!(
            pending_anchor_path.exists(),
            "sidecar .anchor.pending.json deve existir após crash pré-promoção"
        );
        let stale_anchor = load_outbox_wal_tail_anchor(&anchor_path)
            .expect("sidecar .anchor.json deve existir após crash");
        assert_eq!(stale_anchor.expected_wal_record_count, 4);
        let candidate = stale_anchor
            .compaction_epoch_candidate
            .as_deref()
            .expect("compaction_epoch_candidate deve ter sido gravado antes do rename");
        assert_eq!(candidate.expected_wal_record_count, 2);

        let expected_compacted_anchor =
            compute_outbox_wal_tail_anchor(&fs::read_to_string(&wal_path).unwrap())
                .expect("WAL compactado em disco deve ser válido");
        assert_eq!(expected_compacted_anchor.expected_wal_record_count, 2);

        // Sem compaction_epoch_candidate, verify_outbox_wal_tail_continuity falha fechado.
        let mut anchor_without_candidate = stale_anchor.clone();
        anchor_without_candidate.compaction_epoch_candidate = None;
        let without_candidate_err =
            verify_outbox_wal_tail_continuity(&wal_path, &anchor_without_candidate)
                .expect_err("sem compaction_epoch_candidate, WAL compactado deve falhar fechado");
        assert!(
            without_candidate_err
                .to_string()
                .contains(ERR_WAL_TAIL_SUPPRESSION),
            "esperado {ERR_WAL_TAIL_SUPPRESSION}, obtido: {without_candidate_err}"
        );

        // Reabertura deve reconciliar .anchor.pending.json -> .anchor.json de forma idempotente,
        // limpando compaction_epoch_candidate e preservando integridade do tail_chain_digest.
        let reopened = FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
            &wal_path,
            compaction,
            DurabilityProfile::SingleNodeDev,
            None,
        )
        .expect("reabertura pós-crash deve reconciliar .anchor.pending.json sem ERR_WAL_TAIL_SUPPRESSION");

        assert!(
            !pending_anchor_path.exists(),
            "sidecar .anchor.pending.json deve ser promovido e removido no boot"
        );
        let promoted_anchor = load_outbox_wal_tail_anchor(&anchor_path)
            .expect("sidecar promovido deve existir após boot");
        assert_eq!(promoted_anchor, expected_compacted_anchor);
        assert!(
            promoted_anchor.compaction_epoch_candidate.is_none(),
            "compaction_epoch_candidate deve ser limpo após promoção no boot"
        );
        assert_eq!(
            reopened.get_entry(&key_1).await.unwrap().unwrap().state,
            EffectLedgerState::Commit
        );
        assert_eq!(
            reopened.get_entry(&key_2).await.unwrap().unwrap().state,
            EffectLedgerState::Commit
        );

        // Nova escrita após recovery confirma que tail_chain_digest single-pass está sincronizado.
        let key_3 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"k3").to_hex();
        reopened
            .begin_execute(&key_3, &sample_request(&key_3))
            .await
            .expect("escrita subsequente pós-recovery deve suceder");
        drop(reopened);

        // Cenário adicional 1: sidecar .anchor.pending.json órfão (WAL ainda corresponde a .anchor.json)
        // deve ser removido com segurança no boot.
        let orphan_pending = OutboxWalTailAnchor {
            expected_wal_record_count: 99,
            tail_idempotency_key: "orphan-key".to_owned(),
            tail_fence: 99,
            tail_chain_digest: "00".repeat(32),
            compaction_epoch_candidate: None,
        };
        persist_outbox_wal_tail_anchor_atomic(&pending_anchor_path, &orphan_pending)
            .expect("gravação de sidecar pendente órfão para teste deve suceder");
        let reopened_orphan =
            FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
                &wal_path,
                compaction,
                DurabilityProfile::SingleNodeDev,
                None,
            )
            .expect(
                "boot deve limpar sidecar pendente órfão quando WAL corresponde a .anchor.json",
            );
        assert!(
            !pending_anchor_path.exists(),
            "sidecar pendente órfão deve ser removido no boot"
        );
        assert!(reopened_orphan.get_entry(&key_3).await.unwrap().is_some());
        drop(reopened_orphan);

        // Cenário adicional 2: WAL adulterado que não corresponde nem a .anchor.pending.json
        // nem a .anchor.json deve falhar fechado com ERR_WAL_TAIL_SUPPRESSION.
        persist_outbox_wal_tail_anchor_atomic(&pending_anchor_path, &orphan_pending).unwrap();
        let bad_anchor = OutboxWalTailAnchor {
            expected_wal_record_count: 88,
            tail_idempotency_key: "mismatch-key".to_owned(),
            tail_fence: 88,
            tail_chain_digest: "ff".repeat(32),
            compaction_epoch_candidate: None,
        };
        persist_outbox_wal_tail_anchor_atomic(&anchor_path, &bad_anchor).unwrap();
        let mismatch_err = FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
            &wal_path,
            compaction,
            DurabilityProfile::SingleNodeDev,
            None,
        )
        .expect_err("WAL divergente de ambas as âncoras deve falhar fechado");
        assert!(
            matches!(mismatch_err, DispatchOutboxError::Storage(ref msg) if msg.contains(ERR_WAL_TAIL_SUPPRESSION)),
            "esperado ERR_WAL_TAIL_SUPPRESSION, obtido: {mismatch_err:?}"
        );

        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&anchor_path);
        let _ = fs::remove_file(&pending_anchor_path);
    }

    #[tokio::test]
    async fn outbox_compaction_after_rename_fault_preserves_in_memory_wal_record_count() {
        let wal_path = temp_wal_path("after-rename-in-memory-count");
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&wal_path);
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&wal_path);
        let compaction = OutboxWalCompactionConfig {
            min_obsolete_records: 2,
        };

        let (fault_hook, fault_hits) = single_shot_fault(
            OutboxWalFaultPoint::CompactionAfterRename,
            "falha simulada imediatamente após rename e promoção da âncora",
        );

        let outbox = FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
            &wal_path,
            compaction,
            DurabilityProfile::SingleNodeDev,
            Some(fault_hook),
        )
        .expect("abertura inicial do outbox durável deve suceder");

        let key_1 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"ar-k1").to_hex();
        let key_2 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"ar-k2").to_hex();
        let key_3 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"ar-k3").to_hex();

        outbox
            .begin_execute(&key_1, &sample_request(&key_1))
            .await
            .unwrap();
        outbox
            .mark_committed(&key_1, &sample_receipt(&key_1))
            .await
            .unwrap();
        outbox
            .begin_execute(&key_2, &sample_request(&key_2))
            .await
            .unwrap();

        let err = outbox
            .mark_committed(&key_2, &sample_receipt(&key_2))
            .await
            .expect_err("CompactionAfterRename deve propagar erro determinístico");
        assert!(
            matches!(err, DispatchOutboxError::Storage(ref msg) if msg.contains("CompactionAfterRename")),
            "esperado CompactionAfterRename, obtido: {err:?}"
        );
        assert_eq!(
            *fault_hits.lock().unwrap(),
            vec![OutboxWalFaultPoint::CompactionAfterRename]
        );

        // Próximo append_record no MESMO actor vivo não pode usar o wal_record_count antigo (4)
        // nem corromper .anchor.json: deve gravar expected_wal_record_count = 3 (2 compactados + 1).
        outbox
            .begin_execute(&key_3, &sample_request(&key_3))
            .await
            .expect("append subsequente no mesmo actor vivo deve suceder");
        drop(outbox);

        let expected_anchor =
            compute_outbox_wal_tail_anchor(&fs::read_to_string(&wal_path).unwrap())
                .expect("WAL em disco deve ser válido após append subsequente");
        assert_eq!(expected_anchor.expected_wal_record_count, 3);
        let persisted_anchor: OutboxWalTailAnchor =
            serde_json::from_str(&fs::read_to_string(&anchor_path).unwrap()).unwrap();
        assert_eq!(persisted_anchor, expected_anchor);

        // Reabertura limpa sem ERR_WAL_TAIL_SUPPRESSION comprova que .anchor.json permaneceu íntegro.
        let reopened = FileDurableDispatchOutbox::open_with_compaction_profile_and_fault_hook(
            &wal_path,
            compaction,
            DurabilityProfile::SingleNodeDev,
            None,
        )
        .expect("reabertura após CompactionAfterRename + append subsequente deve suceder");
        assert_eq!(
            reopened.get_entry(&key_1).await.unwrap().unwrap().state,
            EffectLedgerState::Commit
        );
        assert_eq!(
            reopened.get_entry(&key_2).await.unwrap().unwrap().state,
            EffectLedgerState::Commit
        );
        assert_eq!(
            reopened.get_entry(&key_3).await.unwrap().unwrap().state,
            EffectLedgerState::Execute
        );

        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&anchor_path);
        let _ = fs::remove_file(&pending_anchor_path);
    }

    #[tokio::test]
    async fn outbox_clears_stale_compaction_candidate_after_crash_before_rename() {
        let wal_path = temp_wal_path("compaction-candidate-before-rename");
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&wal_path);
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&wal_path);
        let compaction = OutboxWalCompactionConfig {
            min_obsolete_records: 1,
        };

        let (fault_hook, _) = single_shot_fault(
            OutboxWalFaultPoint::CompactionBeforeRename,
            "falha injetada em CompactionBeforeRename",
        );
        let outbox = FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &wal_path,
            compaction,
            Some(fault_hook),
        )
        .expect("abertura inicial deve suceder");

        let key_1 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"pre-rename").to_hex();
        let req_1 = sample_request(&key_1);
        let rcpt_1 = sample_receipt(&key_1);

        outbox.begin_execute(&key_1, &req_1).await.unwrap();
        let err = outbox
            .mark_committed(&key_1, &rcpt_1)
            .await
            .expect_err("compactação deve falhar antes do rename");
        assert!(err.to_string().contains("CompactionBeforeRename"));
        drop(outbox);

        let staged_anchor = load_outbox_wal_tail_anchor(&anchor_path).unwrap();
        assert!(staged_anchor.compaction_epoch_candidate.is_some());

        let reopened = FileDurableDispatchOutbox::open(&wal_path)
            .expect("boot deve aceitar âncora principal quando rename não ocorreu");
        assert_eq!(
            reopened.get_entry(&key_1).await.unwrap().unwrap().state,
            EffectLedgerState::Commit
        );
        drop(reopened);

        let cleaned_anchor = load_outbox_wal_tail_anchor(&anchor_path).unwrap();
        assert!(
            cleaned_anchor.compaction_epoch_candidate.is_none(),
            "candidato obsoleto deve ser limpo quando o WAL permanece na época principal"
        );
        assert_eq!(cleaned_anchor.expected_wal_record_count, 2);

        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&anchor_path);
        let _ = fs::remove_file(&pending_anchor_path);
    }

    #[tokio::test]
    async fn outbox_rejects_tampered_wal_and_nested_candidate_fail_closed() {
        let wal_path = temp_wal_path("compaction-candidate-tamper");
        let anchor_path = OutboxWalTailAnchor::sidecar_path(&wal_path);
        let pending_anchor_path = OutboxWalTailAnchor::pending_sidecar_path(&wal_path);
        let compaction = OutboxWalCompactionConfig {
            min_obsolete_records: 1,
        };

        let (fault_hook, _) = single_shot_fault(
            OutboxWalFaultPoint::CompactionBeforeAnchorCommit,
            "falha injetada em CompactionBeforeAnchorCommit",
        );
        let outbox = FileDurableDispatchOutbox::open_with_compaction_and_fault_hook(
            &wal_path,
            compaction,
            Some(fault_hook),
        )
        .unwrap();

        let key_1 = Digest32::blake3(b"ARKHE:TEST:KEY:v1\0", b"tamper").to_hex();
        let req_1 = sample_request(&key_1);
        let rcpt_1 = sample_receipt(&key_1);
        outbox.begin_execute(&key_1, &req_1).await.unwrap();
        let _ = outbox.mark_committed(&key_1, &rcpt_1).await.unwrap_err();
        drop(outbox);

        // 1. Candidato aninhado deve ser rejeitado fail-closed.
        let mut nested_anchor = load_outbox_wal_tail_anchor(&anchor_path).unwrap();
        let inner = nested_anchor
            .compaction_epoch_candidate
            .as_deref()
            .unwrap()
            .clone();
        nested_anchor
            .compaction_epoch_candidate
            .as_deref_mut()
            .unwrap()
            .compaction_epoch_candidate = Some(Box::new(inner));
        let nested_err = verify_outbox_wal_tail_continuity(&wal_path, &nested_anchor)
            .expect_err("candidato aninhado deve falhar fechado");
        assert!(nested_err.to_string().contains(ERR_WAL_TAIL_SUPPRESSION));

        // 2. Truncamento/adulteração do WAL deve falhar fechado mesmo com candidato presente.
        fs::write(&wal_path, "").unwrap();
        let tamper_err = FileDurableDispatchOutbox::open(&wal_path)
            .expect_err("WAL adulterado deve falhar fechado mesmo com candidato");
        assert!(tamper_err.to_string().contains(ERR_WAL_TAIL_SUPPRESSION));

        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&anchor_path);
        let _ = fs::remove_file(&pending_anchor_path);
    }
}
