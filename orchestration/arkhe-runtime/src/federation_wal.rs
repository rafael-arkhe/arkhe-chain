//! Persistência WAL durável de quarentena L10, autoridades Seam S7 e helpers de snapshot (`arkhe-runtime`).

use crate::effect_ledger::{
    normalize_target_instance_id, quarantine_operation_id_hex, validate_effect_transition,
    validate_persisted_target_instance_id, EffectLedgerState, EffectLedgerTransitionRecord,
    QuarantineLedgerEntry, QuarantineLedgerError, QuarantineLedgerOp, QuarantineLedgerStore,
    QuarantineOrderSnapshot,
};
use crate::federation_config::PublishedSeamS7Authority;
use arkhe_federation_proto::NetworkQuarantineOrder;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};
use thiserror::Error;
use uuid::Uuid;

fn sync_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let dir_path = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let dir = File::open(dir_path).map_err(|e| {
            format!(
                "falha ao abrir diretório pai ({}) para fsync: {e}",
                dir_path.display()
            )
        })?;
        dir.sync_all().map_err(|e| {
            format!(
                "falha ao sincronizar diretório pai ({}) após criação do WAL: {e}",
                dir_path.display()
            )
        })?;
    }
    Ok(())
}

fn append_bytes_fsync_with_rollback(file: &mut File, payload: &[u8]) -> Result<(), String> {
    append_bytes_fsync_with_rollback_inner(file, payload, |f, buf| {
        f.write_all(buf)
            .map_err(|e| format!("falha ao gravar no WAL: {e}"))?;
        f.flush()
            .map_err(|e| format!("falha ao executar flush no WAL: {e}"))?;
        f.sync_data()
            .map_err(|e| format!("falha ao executar sync_data no WAL: {e}"))?;
        Ok(())
    })
}

fn append_bytes_fsync_with_rollback_inner<F>(
    file: &mut File,
    payload: &[u8],
    write_and_sync: F,
) -> Result<(), String>
where
    F: FnOnce(&mut File, &[u8]) -> Result<(), String>,
{
    let pre_append_len = file
        .metadata()
        .map_err(|e| format!("falha ao consultar tamanho atual do WAL: {e}"))?
        .len();
    if let Err(err) = write_and_sync(file, payload) {
        let _ = file.set_len(pre_append_len).and_then(|()| file.sync_data());
        return Err(err);
    }
    Ok(())
}

/// Identificador canônico do mecanismo de persistência baseado apenas em WAL com `fsync` local.
pub const WAL_FSYNC_LOCAL_BACKEND: &str = "WAL_fsync_local";

/// Variável de ambiente que seleciona o [`DurabilityProfile`] do runtime.
pub const ENV_DURABILITY_PROFILE: &str = "ARKHE_DURABILITY_PROFILE";

/// Classe de falha alvo avaliada contra [`DurabilityProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureClass {
    /// Falha transitória de processo em nó único com disco local preservado.
    F1ProcessCrash,
    /// Falha de nó/host com perda do disco local (exige plano de controle replicado).
    F3,
}

/// Perfil de durabilidade exigido para persistência do outbox e WALs de federação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum DurabilityProfile {
    /// Ambiente de desenvolvimento em nó único (aceita `WAL_fsync_local`).
    #[default]
    SingleNodeDev,
    /// Plano de controle replicado (rejeita `WAL_fsync_local` isolado para classe de falha `F3`).
    ReplicatedControlPlane,
}

/// Mecanismo de persistência apresentado para validação contra [`DurabilityProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DurabilityBackend {
    /// WAL local em disco único com `fsync`/`sync_data` (`WAL_fsync_local`).
    WalFsyncLocal,
    /// Armazenamento replicado com confirmação em quórum (ex.: PostgreSQL síncrono / consenso).
    ReplicatedQuorum,
}

/// Erros fail-closed emitidos na validação do contrato [`DurabilityProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DurabilityPolicyError {
    #[error(
        "FAIL_CLOSED: [ERR_LOCAL_WAL_PROHIBITED_IN_F3 / DB-ASI-I03] perfil {profile:?} rejeita {WAL_FSYNC_LOCAL_BACKEND} isolado para classe de falha {failure_class:?} ({component})"
    )]
    LocalWalRejectedForF3 {
        component: String,
        profile: DurabilityProfile,
        failure_class: FailureClass,
    },
    #[error(
        "FAIL_CLOSED: valor inválido para {ENV_DURABILITY_PROFILE}: '{0}' (esperado: single_node_dev ou replicated_control_plane)"
    )]
    InvalidProfileEnv(String),
}

/// Contrato de validação fail-closed entre [`DurabilityProfile`], mecanismo de persistência
/// e classe de falha alvo.
pub trait DurabilityPolicy {
    /// Valida se `backend` satisfaz este perfil para `failure_class` no `component` informado.
    fn validate_backend(
        &self,
        backend: DurabilityBackend,
        failure_class: FailureClass,
        component: &str,
    ) -> Result<(), DurabilityPolicyError>;

    /// Atalho fail-closed para validar `WAL_fsync_local` isolado contra a classe de falha `F3`.
    fn validate_local_wal_for_f3(&self, component: &str) -> Result<(), DurabilityPolicyError> {
        self.validate_backend(
            DurabilityBackend::WalFsyncLocal,
            FailureClass::F3,
            component,
        )
    }
}

impl DurabilityProfile {
    /// Interpreta o nome textual canônico do perfil de durabilidade em modo fail-closed.
    pub fn parse_str(raw: &str) -> Result<Self, DurabilityPolicyError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "single_node_dev" | "singlenodedev" => Ok(Self::SingleNodeDev),
            "replicated_control_plane" | "replicatedcontrolplane" => {
                Ok(Self::ReplicatedControlPlane)
            }
            other => Err(DurabilityPolicyError::InvalidProfileEnv(other.to_owned())),
        }
    }

    /// Carrega [`DurabilityProfile`] de `ARKHE_DURABILITY_PROFILE`, assumindo
    /// [`DurabilityProfile::SingleNodeDev`] quando ausente ou vazio e falhando fechado
    /// para valores desconhecidos.
    pub fn from_env() -> Result<Self, DurabilityPolicyError> {
        match env::var(ENV_DURABILITY_PROFILE) {
            Ok(raw) if !raw.trim().is_empty() => Self::parse_str(&raw),
            _ => Ok(Self::SingleNodeDev),
        }
    }
}

impl DurabilityPolicy for DurabilityProfile {
    fn validate_backend(
        &self,
        backend: DurabilityBackend,
        failure_class: FailureClass,
        component: &str,
    ) -> Result<(), DurabilityPolicyError> {
        if matches!(self, Self::ReplicatedControlPlane)
            && matches!(backend, DurabilityBackend::WalFsyncLocal)
            && matches!(failure_class, FailureClass::F3)
        {
            return Err(DurabilityPolicyError::LocalWalRejectedForF3 {
                component: component.to_owned(),
                profile: *self,
                failure_class,
            });
        }
        Ok(())
    }
}

/// Converte uma [`NetworkQuarantineOrder`] assinada para [`QuarantineOrderSnapshot`] serializável em WAL.
#[must_use]
pub fn quarantine_order_to_snapshot(order: &NetworkQuarantineOrder) -> QuarantineOrderSnapshot {
    QuarantineOrderSnapshot {
        protocol_version: order.protocol_version.clone(),
        order_id: order.order_id.clone(),
        issuer_hub_id: order.issuer_hub_id.clone(),
        region_id: order.region_id.clone(),
        reason: order.reason.clone(),
        coherence_score_e6: order.coherence_score_e6,
        threshold_e6: order.threshold_e6,
        issued_at_unix: order.issued_at_unix,
        expires_at_unix: order.expires_at_unix,
        canonical_digest_hex: hex::encode(&order.canonical_digest),
        signer_public_key_hex: hex::encode(&order.signer_public_key),
        signature_hex: hex::encode(&order.signature),
        ood_hold_state: order.ood_hold_state,
    }
}

/// Reconstrói uma [`NetworkQuarantineOrder`] assinada a partir de um [`QuarantineOrderSnapshot`] persistido.
pub fn quarantine_order_from_snapshot(
    snapshot: &QuarantineOrderSnapshot,
) -> Result<NetworkQuarantineOrder, QuarantineLedgerError> {
    let canonical_digest = hex::decode(&snapshot.canonical_digest_hex).map_err(|e| {
        QuarantineLedgerError::CorruptedWal(format!("canonical_digest_hex inválido: {e}"))
    })?;
    let signer_public_key = hex::decode(&snapshot.signer_public_key_hex).map_err(|e| {
        QuarantineLedgerError::CorruptedWal(format!("signer_public_key_hex inválido: {e}"))
    })?;
    let signature = hex::decode(&snapshot.signature_hex)
        .map_err(|e| QuarantineLedgerError::CorruptedWal(format!("signature_hex inválido: {e}")))?;
    Ok(NetworkQuarantineOrder {
        protocol_version: snapshot.protocol_version.clone(),
        order_id: snapshot.order_id.clone(),
        issuer_hub_id: snapshot.issuer_hub_id.clone(),
        region_id: snapshot.region_id.clone(),
        reason: snapshot.reason.clone(),
        coherence_score_e6: snapshot.coherence_score_e6,
        threshold_e6: snapshot.threshold_e6,
        issued_at_unix: snapshot.issued_at_unix,
        expires_at_unix: snapshot.expires_at_unix,
        attestations: Vec::new(),
        canonical_digest,
        signer_public_key,
        signature,
        ood_hold_state: snapshot.ood_hold_state,
    })
}

/// Deriva o caminho determinístico do WAL durável de quarentena L10 a partir do
/// `correlated_audit_path` configurado.
#[must_use]
pub fn derive_quarantine_ledger_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".quarantine.wal.ndjson");
    PathBuf::from(os)
}

/// Deriva o caminho determinístico do WAL durável de autoridades Seam S7 a partir do
/// `correlated_audit_path` configurado.
#[must_use]
pub fn derive_seam_s7_authority_wal_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".seam_s7.wal.ndjson");
    PathBuf::from(os)
}

/// Erros fail-closed de persistência e reidratação do WAL de autoridades Seam S7.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SeamS7AuthorityStoreError {
    #[error("FAIL_CLOSED: falha de persistência do WAL Seam S7: {0}")]
    Persistence(String),
    #[error("FAIL_CLOSED: WAL Seam S7 corrompido: {0}")]
    CorruptedWal(String),
    #[error("FAIL_CLOSED: campo inválido '{field}' no store Seam S7: {reason}")]
    InvalidField { field: &'static str, reason: String },
    #[error("FAIL_CLOSED: lock interno do store Seam S7 envenenado")]
    LockPoisoned,
}

/// Registro append-only NDJSON persistido no WAL de autoridades Seam S7 (`.seam_s7.wal.ndjson`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SeamS7AuthorityWalRecord {
    /// Registro Write-Ahead gravado com `fsync` **antes** do envio da transação on-chain
    /// `registerAuthorityTokenWithEnvelope` (`tx_hash` vazio até confirmação).
    Pending { authority: PublishedSeamS7Authority },
    /// Confirmação durável de um `AuthorityToken` publicado on-chain (promove `Pending -> Published`
    /// com `tx_hash` final).
    Published { authority: PublishedSeamS7Authority },
    /// Cancelamento durável de um registro `Pending` cuja publicação on-chain falhou.
    Aborted { token_id: String, reason: String },
    Revoked {
        token_id: String,
        revoked_at_unix: i64,
        tx_hash: String,
    },
}

/// Contrato durável para persistência e reidratação de tokens `AuthorityToken` publicados no
/// `SeamS7AuthorityVerifier.sol`, garantindo revogação em cascata após reinícios do `arkhe-runtime`.
pub trait SeamS7AuthorityStore: Send + Sync {
    /// Persiste de forma durável um registro Write-Ahead (`Pending`) **antes** do envio da
    /// transação on-chain `registerAuthorityTokenWithEnvelope`, fechando a janela de token órfão.
    fn record_pending(
        &self,
        authority: PublishedSeamS7Authority,
    ) -> Result<(), SeamS7AuthorityStoreError>;

    /// Marca como abortado um registro `Pending` cuja publicação on-chain retornou erro, removendo-o
    /// do conjunto ativo de autoridades.
    fn abort_pending(&self, token_id: &str, reason: &str) -> Result<(), SeamS7AuthorityStoreError>;

    /// Persiste de forma durável um `AuthorityToken` publicado on-chain no Seam S7, promovendo
    /// eventual registro `Pending` para `Published` com o `tx_hash` final.
    fn record_published(
        &self,
        authority: PublishedSeamS7Authority,
    ) -> Result<(), SeamS7AuthorityStoreError>;

    /// Persiste de forma durável a revogação bem-sucedida de um `AuthorityToken` no Seam S7.
    fn record_revoked(
        &self,
        token_id: &str,
        revoked_at_unix: i64,
        tx_hash: &str,
    ) -> Result<(), SeamS7AuthorityStoreError>;

    /// Retorna todos os tokens `AuthorityToken` ativos (`Pending` e `Published` não expirados e
    /// ainda não revogados nem abortados).
    fn list_active(&self) -> Result<Vec<PublishedSeamS7Authority>, SeamS7AuthorityStoreError>;

    /// Remove do conjunto ativo os tokens cujo `expires_at <= now_unix`, preservando os não expirados.
    fn prune_expired(&self, now_unix: u64) -> Result<usize, SeamS7AuthorityStoreError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum QuarantineWalRecord {
    Prepare {
        entry: QuarantineLedgerEntry,
    },
    Transition {
        transition: EffectLedgerTransitionRecord,
        entry: QuarantineLedgerEntry,
    },
    ReconciliationProgress {
        order_id: String,
        fence: u64,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        updated_at_unix: i64,
    },
}

pub(crate) fn normalize_peer_ids(peer_ids: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = peer_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().collect()
}

const QUARANTINE_WAL_WRITER_QUEUE_CAPACITY: usize = 128;

enum WalBatchReply {
    Async(tokio::sync::oneshot::Sender<Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>>),
    Sync(std::sync::mpsc::SyncSender<Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>>),
}

impl WalBatchReply {
    fn send(self, result: Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

struct WalBatchRequest {
    ops: Vec<QuarantineLedgerOp>,
    reply: WalBatchReply,
}

#[derive(Debug, Clone, Default)]
struct PublishedLedgerState {
    entries: BTreeMap<String, QuarantineLedgerEntry>,
    /// Índice secundário `target_instance_id -> {order_id}` para entradas em estados ativos
    /// ou potencialmente ativos (`Prepare`, `Execute`, `ReconciliationRequired`, `Commit`).
    /// Entradas em `Compensate` são removidas do índice para evitar acúmulo ilimitado.
    instance_index: BTreeMap<String, BTreeSet<String>>,
}

impl PublishedLedgerState {
    fn from_entries(entries: BTreeMap<String, QuarantineLedgerEntry>) -> Self {
        let mut published = Self {
            entries: BTreeMap::new(),
            instance_index: BTreeMap::new(),
        };
        for entry in entries.values() {
            published.index_entry(entry);
        }
        published.entries = entries;
        published
    }

    fn index_entry(&mut self, entry: &QuarantineLedgerEntry) {
        if let Some(ref instance_id) = entry.target_instance_id {
            if entry.state == EffectLedgerState::Compensate {
                if let Some(order_ids) = self.instance_index.get_mut(instance_id) {
                    order_ids.remove(&entry.order_id);
                    if order_ids.is_empty() {
                        self.instance_index.remove(instance_id);
                    }
                }
            } else {
                self.instance_index
                    .entry(instance_id.clone())
                    .or_default()
                    .insert(entry.order_id.clone());
            }
        }
    }
}

/// Implementação durável em disco/WAL (NDJSON append-only com `flush` + `sync_data` / `fsync`)
/// da interface [`QuarantineLedgerStore`], com actor de escrita dedicado em thread bloqueante
/// dono de um único descritor de arquivo aberto em modo append e canal limitado com backpressure.
pub struct WalQuarantineLedgerStore {
    path: PathBuf,
    remove_on_drop: bool,
    published: Arc<RwLock<PublishedLedgerState>>,
    writer_tx: Option<tokio::sync::mpsc::Sender<WalBatchRequest>>,
    writer_handle: Option<std::thread::JoinHandle<()>>,
}

impl WalQuarantineLedgerStore {
    /// Abre (ou cria) o WAL de quarentena L10 em `path` sob o perfil padrão [`DurabilityProfile::SingleNodeDev`]
    /// e reidrata todas as entradas persistidas em modo estritamente fail-closed.
    ///
    /// Restrito a `#[cfg(test)]`; consumidores de produção devem usar obrigatoriamente
    /// [`Self::open_with_profile`] com um [`DurabilityProfile`] resolvido via
    /// [`DurabilityProfile::from_env`].
    #[cfg(test)]
    pub fn open(path: PathBuf) -> Result<Self, QuarantineLedgerError> {
        Self::open_with_profile(path, DurabilityProfile::SingleNodeDev)
    }

    /// Abre (ou cria) o WAL de quarentena L10 em `path` validando [`DurabilityProfile`].
    ///
    /// Falha fechado quando `profile` é [`DurabilityProfile::ReplicatedControlPlane`],
    /// rejeitando `WAL_fsync_local` isolado para a classe de falha `F3`.
    pub fn open_with_profile(
        path: PathBuf,
        profile: DurabilityProfile,
    ) -> Result<Self, QuarantineLedgerError> {
        profile
            .validate_local_wal_for_f3("WalQuarantineLedgerStore")
            .map_err(|e| QuarantineLedgerError::Persistence(e.to_string()))?;
        Self::open_internal(path, false)
    }

    /// Abre um WAL temporário em disco (com `fsync`) para instâncias de teste sem
    /// `correlated_audit_path` explícito, removendo o arquivo ao destruir a instância.
    ///
    /// Restrito a `#[cfg(test)]`; consumidores de produção devem usar obrigatoriamente
    /// [`Self::open_ephemeral_with_profile`].
    #[cfg(test)]
    pub fn open_ephemeral() -> Result<Self, QuarantineLedgerError> {
        Self::open_ephemeral_with_profile(DurabilityProfile::SingleNodeDev)
    }

    /// Abre um WAL temporário em disco validando [`DurabilityProfile`] em modo fail-closed.
    pub fn open_ephemeral_with_profile(
        profile: DurabilityProfile,
    ) -> Result<Self, QuarantineLedgerError> {
        profile
            .validate_local_wal_for_f3("WalQuarantineLedgerStore")
            .map_err(|e| QuarantineLedgerError::Persistence(e.to_string()))?;
        let path = env::temp_dir().join(format!(
            "arkhe-quarantine-wal-{}-{}.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        Self::open_internal(path, true)
    }

    fn open_internal(path: PathBuf, remove_on_drop: bool) -> Result<Self, QuarantineLedgerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    QuarantineLedgerError::Persistence(format!(
                        "falha ao criar diretório do WAL {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let existed_before_open = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao abrir WAL {}: {e}",
                    path.display()
                ))
            })?;
        if !existed_before_open {
            sync_parent_dir(&path).map_err(QuarantineLedgerError::Persistence)?;
        }

        let initial_entries = Self::replay_wal(&path)?;
        let published = Arc::new(RwLock::new(PublishedLedgerState::from_entries(
            initial_entries.clone(),
        )));
        let published_for_actor = Arc::clone(&published);
        let (writer_tx, mut writer_rx) =
            tokio::sync::mpsc::channel::<WalBatchRequest>(QUARANTINE_WAL_WRITER_QUEUE_CAPACITY);
        let writer_handle = std::thread::Builder::new()
            .name("arkhe-quarantine-wal-writer".into())
            .spawn(move || {
                Self::run_writer_actor(file, initial_entries, published_for_actor, &mut writer_rx);
            })
            .map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao iniciar thread do actor WAL de quarentena: {e}"
                ))
            })?;

        Ok(Self {
            path,
            remove_on_drop,
            published,
            writer_tx: Some(writer_tx),
            writer_handle: Some(writer_handle),
        })
    }

    /// Retorna o caminho do arquivo WAL persistido em disco.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn run_writer_actor(
        mut file: File,
        mut state: BTreeMap<String, QuarantineLedgerEntry>,
        published: Arc<RwLock<PublishedLedgerState>>,
        rx: &mut tokio::sync::mpsc::Receiver<WalBatchRequest>,
    ) {
        while let Some(req) = rx.blocking_recv() {
            let result = Self::apply_batch_on_actor(&mut file, &mut state, &published, req.ops);
            req.reply.send(result);
        }
    }

    fn apply_batch_on_actor(
        file: &mut File,
        state: &mut BTreeMap<String, QuarantineLedgerEntry>,
        published: &Arc<RwLock<PublishedLedgerState>>,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }

        let mut overlay: BTreeMap<String, QuarantineLedgerEntry> = BTreeMap::new();
        let mut records: Vec<QuarantineWalRecord> = Vec::with_capacity(ops.len());
        let mut outputs: Vec<QuarantineLedgerEntry> = Vec::with_capacity(ops.len());

        for op in ops {
            match op {
                QuarantineLedgerOp::Prepare {
                    order,
                    required_peer_hub_ids,
                    target_instance_id,
                    now_unix,
                } => {
                    if order.order_id.trim().is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "order_id",
                                reason: "order_id de quarentena não pode ser vazio".into(),
                            },
                        ));
                    }
                    if overlay.contains_key(&order.order_id) || state.contains_key(&order.order_id)
                    {
                        return Err(QuarantineLedgerError::DuplicateOrder(order.order_id));
                    }
                    let normalized_target = target_instance_id
                        .as_deref()
                        .map(normalize_target_instance_id)
                        .transpose()?;
                    let entry = QuarantineLedgerEntry {
                        operation_id: quarantine_operation_id_hex(&order.order_id),
                        order_id: order.order_id.clone(),
                        state: EffectLedgerState::Prepare,
                        fence: 1,
                        pending_peer_hub_ids: normalize_peer_ids(required_peer_hub_ids),
                        acked_peer_hub_ids: Vec::new(),
                        order,
                        target_instance_id: normalized_target,
                        receipt_digest: None,
                        reason: None,
                        updated_at_unix: now_unix,
                    };
                    records.push(QuarantineWalRecord::Prepare {
                        entry: entry.clone(),
                    });
                    overlay.insert(entry.order_id.clone(), entry.clone());
                    outputs.push(entry);
                }
                QuarantineLedgerOp::Transition {
                    order_id,
                    to_state,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    receipt_digest,
                    reason,
                    now_unix,
                } => {
                    let current = overlay
                        .get(&order_id)
                        .or_else(|| state.get(&order_id))
                        .ok_or_else(|| QuarantineLedgerError::OrderNotFound(order_id.clone()))?;

                    let pending = normalize_peer_ids(pending_peer_hub_ids);
                    let acked = normalize_peer_ids(acked_peer_hub_ids);
                    if to_state == EffectLedgerState::Commit && !pending.is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "pending_peer_hub_ids",
                                reason: "transição para Commit exige zero peers pendentes".into(),
                            },
                        ));
                    }

                    let next_fence = current.fence.saturating_add(1);
                    let transition = EffectLedgerTransitionRecord::new(
                        current.operation_id.clone(),
                        current.state,
                        to_state,
                        next_fence,
                        receipt_digest.clone(),
                        reason.clone(),
                    )?;

                    let updated = QuarantineLedgerEntry {
                        order_id: current.order_id.clone(),
                        operation_id: current.operation_id.clone(),
                        state: to_state,
                        fence: next_fence,
                        pending_peer_hub_ids: pending,
                        acked_peer_hub_ids: acked,
                        order: current.order.clone(),
                        target_instance_id: current.target_instance_id.clone(),
                        receipt_digest,
                        reason,
                        updated_at_unix: now_unix,
                    };
                    records.push(QuarantineWalRecord::Transition {
                        transition,
                        entry: updated.clone(),
                    });
                    overlay.insert(updated.order_id.clone(), updated.clone());
                    outputs.push(updated);
                }
                QuarantineLedgerOp::ReconciliationProgress {
                    order_id,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    now_unix,
                } => {
                    let current = overlay
                        .get(&order_id)
                        .or_else(|| state.get(&order_id))
                        .ok_or_else(|| QuarantineLedgerError::OrderNotFound(order_id.clone()))?;

                    if current.state != EffectLedgerState::ReconciliationRequired {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidTransition {
                                from: current.state,
                                to: EffectLedgerState::ReconciliationRequired,
                            },
                        ));
                    }
                    let pending = normalize_peer_ids(pending_peer_hub_ids);
                    if pending.is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "pending_peer_hub_ids",
                                reason: "progresso de reconciliação exige ao menos 1 peer pendente; use transition(..., Commit) quando todos confirmarem".into(),
                            },
                        ));
                    }
                    if reason.trim().is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "reason",
                                reason: "motivo de reconciliação pendente não pode ser vazio"
                                    .into(),
                            },
                        ));
                    }
                    let acked = normalize_peer_ids(acked_peer_hub_ids);
                    let next_fence = current.fence.saturating_add(1);
                    records.push(QuarantineWalRecord::ReconciliationProgress {
                        order_id: current.order_id.clone(),
                        fence: next_fence,
                        pending_peer_hub_ids: pending.clone(),
                        acked_peer_hub_ids: acked.clone(),
                        reason: reason.clone(),
                        updated_at_unix: now_unix,
                    });

                    let mut updated = current.clone();
                    updated.fence = next_fence;
                    updated.pending_peer_hub_ids = pending;
                    updated.acked_peer_hub_ids = acked;
                    updated.reason = Some(reason);
                    updated.updated_at_unix = now_unix;
                    overlay.insert(updated.order_id.clone(), updated.clone());
                    outputs.push(updated);
                }
            }
        }

        let mut payload = Vec::new();
        for record in &records {
            let line = serde_json::to_string(record).map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao serializar registro WAL de quarentena: {e}"
                ))
            })?;
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
        }

        append_bytes_fsync_with_rollback(file, &payload)
            .map_err(QuarantineLedgerError::Persistence)?;

        {
            let mut guard = published
                .write()
                .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
            for (order_id, entry) in overlay {
                state.insert(order_id.clone(), entry.clone());
                guard.index_entry(&entry);
                guard.entries.insert(order_id, entry);
            }
        }

        Ok(outputs)
    }

    async fn submit_batch_async(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.writer_tx.as_ref().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado".into(),
            )
        })?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(WalBatchRequest {
            ops,
            reply: WalBatchReply::Async(reply_tx),
        })
        .await
        .map_err(|_| {
            QuarantineLedgerError::Persistence(
                "canal do actor de escrita WAL de quarentena fechado".into(),
            )
        })?;
        reply_rx.await.map_err(|_| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado antes da confirmação".into(),
            )
        })?
    }

    fn submit_batch_sync(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.writer_tx.as_ref().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado".into(),
            )
        })?;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let mut req = WalBatchRequest {
            ops,
            reply: WalBatchReply::Sync(reply_tx),
        };
        loop {
            match tx.try_send(req) {
                Ok(()) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                    req = returned;
                    std::thread::yield_now();
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return Err(QuarantineLedgerError::Persistence(
                        "canal do actor de escrita WAL de quarentena fechado".into(),
                    ));
                }
            }
        }
        reply_rx.recv().map_err(|_| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado antes da confirmação".into(),
            )
        })?
    }

    fn replay_wal(
        path: &Path,
    ) -> Result<BTreeMap<String, QuarantineLedgerEntry>, QuarantineLedgerError> {
        let file = File::open(path).map_err(|e| {
            QuarantineLedgerError::Persistence(format!("falha ao ler WAL {}: {e}", path.display()))
        })?;
        let reader = BufReader::new(file);
        let mut entries: BTreeMap<String, QuarantineLedgerEntry> = BTreeMap::new();

        for (idx, line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line.map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "erro de I/O na linha {line_no} do WAL: {e}"
                ))
            })?;
            if raw.trim().is_empty() {
                continue;
            }
            let record: QuarantineWalRecord = arkhe_verify_core::from_json_str_strict(&raw)
                .map_err(|e| {
                    QuarantineLedgerError::CorruptedWal(format!(
                        "JSON inválido na linha {line_no} do WAL: {e}"
                    ))
                })?;
            match record {
                QuarantineWalRecord::Prepare { entry } => {
                    if entry.state != EffectLedgerState::Prepare || entry.fence != 1 {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: registro Prepare inválido (state={}, fence={})",
                            entry.state, entry.fence
                        )));
                    }
                    let expected_op = quarantine_operation_id_hex(&entry.order_id);
                    if entry.operation_id != expected_op {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: operation_id divergente para order_id '{}'",
                            entry.order_id
                        )));
                    }
                    if entries.contains_key(&entry.order_id) {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: Prepare duplicado para order_id '{}'",
                            entry.order_id
                        )));
                    }
                    if let Some(ref target) = entry.target_instance_id {
                        validate_persisted_target_instance_id(target).map_err(|e| {
                            QuarantineLedgerError::CorruptedWal(format!("linha {line_no}: {e}"))
                        })?;
                    }
                    let _ = quarantine_order_from_snapshot(&entry.order)?;
                    entries.insert(entry.order_id.clone(), entry);
                }
                QuarantineWalRecord::Transition { transition, entry } => {
                    transition.validate()?;
                    let existing = entries.get(&entry.order_id).ok_or_else(|| {
                        QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: Transition sem Prepare prévio para '{}'",
                            entry.order_id
                        ))
                    })?;
                    if transition.operation_id != existing.operation_id
                        || transition.from_state != existing.state
                        || transition.to_state != entry.state
                        || transition.fence != existing.fence.saturating_add(1)
                        || entry.fence != transition.fence
                        || entry.target_instance_id != existing.target_instance_id
                    {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: sequência de transição/fence inválida para '{}'",
                            entry.order_id
                        )));
                    }
                    validate_effect_transition(existing.state, entry.state)?;
                    entries.insert(entry.order_id.clone(), entry);
                }
                QuarantineWalRecord::ReconciliationProgress {
                    order_id,
                    fence,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    updated_at_unix,
                } => {
                    let existing = entries.get_mut(&order_id).ok_or_else(|| {
                        QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: ReconciliationProgress sem entrada para '{order_id}'"
                        ))
                    })?;
                    if existing.state != EffectLedgerState::ReconciliationRequired
                        || fence != existing.fence.saturating_add(1)
                        || pending_peer_hub_ids.is_empty()
                        || reason.trim().is_empty()
                    {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: ReconciliationProgress inválido para '{order_id}'"
                        )));
                    }
                    existing.fence = fence;
                    existing.pending_peer_hub_ids = normalize_peer_ids(pending_peer_hub_ids);
                    existing.acked_peer_hub_ids = normalize_peer_ids(acked_peer_hub_ids);
                    existing.reason = Some(reason);
                    existing.updated_at_unix = updated_at_unix;
                }
            }
        }

        Ok(entries)
    }
}

impl Drop for WalQuarantineLedgerStore {
    fn drop(&mut self) {
        drop(self.writer_tx.take());
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
        }
        if self.remove_on_drop {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[async_trait::async_trait]
impl QuarantineLedgerStore for WalQuarantineLedgerStore {
    fn prepare_for_instance(
        &self,
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        target_instance_id: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self.submit_batch_sync(vec![QuarantineLedgerOp::Prepare {
            order,
            required_peer_hub_ids,
            target_instance_id,
            now_unix,
        }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar prepare".into())
        })
    }

    fn transition(
        &self,
        order_id: &str,
        to_state: EffectLedgerState,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        receipt_digest: Option<String>,
        reason: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self.submit_batch_sync(vec![QuarantineLedgerOp::Transition {
            order_id: order_id.to_owned(),
            to_state,
            pending_peer_hub_ids,
            acked_peer_hub_ids,
            receipt_digest,
            reason,
            now_unix,
        }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar transition".into())
        })
    }

    fn record_reconciliation_progress(
        &self,
        order_id: &str,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results =
            self.submit_batch_sync(vec![QuarantineLedgerOp::ReconciliationProgress {
                order_id: order_id.to_owned(),
                pending_peer_hub_ids,
                acked_peer_hub_ids,
                reason,
                now_unix,
            }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "lote vazio ao executar record_reconciliation_progress".into(),
            )
        })
    }

    async fn append_batch_async(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        self.submit_batch_async(ops).await
    }

    fn get(&self, order_id: &str) -> Result<Option<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let guard = self
            .published
            .read()
            .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
        Ok(guard.entries.get(order_id).cloned())
    }

    fn list_entries(&self) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let guard = self
            .published
            .read()
            .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
        Ok(guard.entries.values().cloned().collect())
    }

    fn active_entries_for_instance(
        &self,
        instance_id: &str,
        now_unix: i64,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let normalized = normalize_target_instance_id(instance_id)?;
        let guard = self
            .published
            .read()
            .map_err(|_| QuarantineLedgerError::LockPoisoned)?;

        // Checagem autoritativa de equivalência índice–tabela (DB-ASI-I05 / DB-T13):
        // o conjunto de order_ids no índice secundário para `normalized` deve coincidir
        // estritamente com a varredura autoritativa em `guard.entries`.
        let authoritative_ids: BTreeSet<&str> = guard
            .entries
            .values()
            .filter(|entry| {
                entry.target_instance_id.as_deref() == Some(normalized.as_str())
                    && entry.state != EffectLedgerState::Compensate
            })
            .map(|entry| entry.order_id.as_str())
            .collect();

        let indexed_entry = guard.instance_index.get(&normalized);
        if let Some(order_ids) = indexed_entry {
            if order_ids.is_empty() {
                return Err(QuarantineLedgerError::IndexTableDrift(format!(
                    "chave '{normalized}' presente com conjunto vazio no índice secundário"
                )));
            }
            for order_id in order_ids {
                let Some(entry) = guard.entries.get(order_id) else {
                    return Err(QuarantineLedgerError::IndexTableDrift(format!(
                        "order_id '{order_id}' presente no índice secundário para '{normalized}' ausente da tabela autoritativa"
                    )));
                };
                if entry.target_instance_id.as_deref() != Some(normalized.as_str()) {
                    return Err(QuarantineLedgerError::IndexTableDrift(format!(
                        "order_id '{order_id}' indexado sob '{normalized}' pertence a target_instance_id={:?} na tabela autoritativa",
                        entry.target_instance_id
                    )));
                }
                if entry.state == EffectLedgerState::Compensate {
                    return Err(QuarantineLedgerError::IndexTableDrift(format!(
                        "order_id '{order_id}' em estado Compensate permaneceu no índice secundário para '{normalized}'"
                    )));
                }
            }
        }

        let indexed_ids: BTreeSet<&str> = indexed_entry
            .map(|set| set.iter().map(String::as_str).collect())
            .unwrap_or_default();
        if indexed_ids != authoritative_ids {
            return Err(QuarantineLedgerError::IndexTableDrift(format!(
                "divergência entre índice secundário ({:?}) e tabela autoritativa ({:?}) para '{normalized}'",
                indexed_ids, authoritative_ids
            )));
        }

        let mut active = Vec::with_capacity(indexed_ids.len());
        for order_id in indexed_ids {
            if let Some(entry) = guard.entries.get(order_id) {
                if entry.is_quarantine_active(now_unix) {
                    active.push(entry.clone());
                }
            }
        }
        Ok(active)
    }
}

/// Implementação durável em disco/WAL (NDJSON append-only com `flush` + `sync_data`)
/// da interface [`SeamS7AuthorityStore`], garantindo reidratação fail-closed após reinícios
/// do `arkhe-runtime`.
pub struct WalSeamS7AuthorityStore {
    path: PathBuf,
    remove_on_drop: bool,
    writer: Mutex<File>,
    active: RwLock<BTreeMap<String, PublishedSeamS7Authority>>,
}

impl WalSeamS7AuthorityStore {
    /// Abre (ou cria) o WAL de autoridades Seam S7 em `path` sob [`DurabilityProfile::SingleNodeDev`]
    /// e reidrata todas as entradas persistidas em modo estritamente fail-closed.
    ///
    /// Restrito a `#[cfg(test)]`; consumidores de produção devem usar obrigatoriamente
    /// [`Self::open_with_profile`] com um [`DurabilityProfile`] resolvido via
    /// [`DurabilityProfile::from_env`].
    #[cfg(test)]
    pub fn open(path: PathBuf) -> Result<Self, SeamS7AuthorityStoreError> {
        Self::open_with_profile(path, DurabilityProfile::SingleNodeDev)
    }

    /// Abre (ou cria) o WAL de autoridades Seam S7 validando [`DurabilityProfile`].
    ///
    /// Falha fechado quando `profile` é [`DurabilityProfile::ReplicatedControlPlane`],
    /// rejeitando `WAL_fsync_local` isolado para a classe de falha `F3`.
    pub fn open_with_profile(
        path: PathBuf,
        profile: DurabilityProfile,
    ) -> Result<Self, SeamS7AuthorityStoreError> {
        profile
            .validate_local_wal_for_f3("WalSeamS7AuthorityStore")
            .map_err(|e| SeamS7AuthorityStoreError::Persistence(e.to_string()))?;
        Self::open_internal(path, false)
    }

    /// Abre um WAL temporário em disco (com `fsync`) para instâncias de teste sem
    /// `correlated_audit_path` explícito, removendo o arquivo ao destruir a instância.
    ///
    /// Restrito a `#[cfg(test)]`; consumidores de produção devem usar obrigatoriamente
    /// [`Self::open_ephemeral_with_profile`].
    #[cfg(test)]
    pub fn open_ephemeral() -> Result<Self, SeamS7AuthorityStoreError> {
        Self::open_ephemeral_with_profile(DurabilityProfile::SingleNodeDev)
    }

    /// Abre um WAL temporário de autoridades Seam S7 validando [`DurabilityProfile`] fail-closed.
    pub fn open_ephemeral_with_profile(
        profile: DurabilityProfile,
    ) -> Result<Self, SeamS7AuthorityStoreError> {
        profile
            .validate_local_wal_for_f3("WalSeamS7AuthorityStore")
            .map_err(|e| SeamS7AuthorityStoreError::Persistence(e.to_string()))?;
        let path = env::temp_dir().join(format!(
            "arkhe-seam-s7-wal-{}-{}.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        Self::open_internal(path, true)
    }

    fn open_internal(
        path: PathBuf,
        remove_on_drop: bool,
    ) -> Result<Self, SeamS7AuthorityStoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    SeamS7AuthorityStoreError::Persistence(format!(
                        "falha ao criar diretório do WAL Seam S7 {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let existed_before_open = path.exists();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                SeamS7AuthorityStoreError::Persistence(format!(
                    "falha ao abrir WAL Seam S7 {}: {e}",
                    path.display()
                ))
            })?;
        if !existed_before_open {
            sync_parent_dir(&path).map_err(SeamS7AuthorityStoreError::Persistence)?;
        }

        let initial_active = Self::replay_wal(&path)?;
        Ok(Self {
            path,
            remove_on_drop,
            writer: Mutex::new(file),
            active: RwLock::new(initial_active),
        })
    }

    /// Retorna o caminho do arquivo WAL persistido em disco.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn append_records_fsync(
        file: &mut File,
        records: &[SeamS7AuthorityWalRecord],
    ) -> Result<(), SeamS7AuthorityStoreError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut payload = Vec::new();
        for record in records {
            let line = serde_json::to_string(record).map_err(|e| {
                SeamS7AuthorityStoreError::Persistence(format!(
                    "falha ao serializar registro WAL Seam S7: {e}"
                ))
            })?;
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
        }
        append_bytes_fsync_with_rollback(file, &payload)
            .map_err(SeamS7AuthorityStoreError::Persistence)
    }

    fn replay_wal(
        path: &Path,
    ) -> Result<BTreeMap<String, PublishedSeamS7Authority>, SeamS7AuthorityStoreError> {
        let file = File::open(path).map_err(|e| {
            SeamS7AuthorityStoreError::Persistence(format!(
                "falha ao ler WAL Seam S7 {}: {e}",
                path.display()
            ))
        })?;
        let reader = BufReader::new(file);
        let mut active: BTreeMap<String, PublishedSeamS7Authority> = BTreeMap::new();

        for (idx, line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line.map_err(|e| {
                SeamS7AuthorityStoreError::Persistence(format!(
                    "erro de I/O na linha {line_no} do WAL Seam S7: {e}"
                ))
            })?;
            if raw.trim().is_empty() {
                continue;
            }
            let record: SeamS7AuthorityWalRecord = arkhe_verify_core::from_json_str_strict(&raw)
                .map_err(|e| {
                    SeamS7AuthorityStoreError::CorruptedWal(format!(
                        "JSON inválido na linha {line_no} do WAL Seam S7: {e}"
                    ))
                })?;
            match record {
                SeamS7AuthorityWalRecord::Pending { authority } => {
                    if authority.token_id.trim().is_empty() {
                        return Err(SeamS7AuthorityStoreError::CorruptedWal(format!(
                            "linha {line_no}: registro Pending com token_id vazio"
                        )));
                    }
                    active.insert(authority.token_id.clone(), authority);
                }
                SeamS7AuthorityWalRecord::Published { authority } => {
                    if authority.token_id.trim().is_empty() {
                        return Err(SeamS7AuthorityStoreError::CorruptedWal(format!(
                            "linha {line_no}: registro Published com token_id vazio"
                        )));
                    }
                    active.insert(authority.token_id.clone(), authority);
                }
                SeamS7AuthorityWalRecord::Aborted { token_id, .. } => {
                    if token_id.trim().is_empty() {
                        return Err(SeamS7AuthorityStoreError::CorruptedWal(format!(
                            "linha {line_no}: registro Aborted com token_id vazio"
                        )));
                    }
                    active.remove(&token_id);
                }
                SeamS7AuthorityWalRecord::Revoked { token_id, .. } => {
                    if token_id.trim().is_empty() {
                        return Err(SeamS7AuthorityStoreError::CorruptedWal(format!(
                            "linha {line_no}: registro Revoked com token_id vazio"
                        )));
                    }
                    active.remove(&token_id);
                }
            }
        }

        Ok(active)
    }
}

impl Drop for WalSeamS7AuthorityStore {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl SeamS7AuthorityStore for WalSeamS7AuthorityStore {
    fn record_pending(
        &self,
        authority: PublishedSeamS7Authority,
    ) -> Result<(), SeamS7AuthorityStoreError> {
        if authority.token_id.trim().is_empty() {
            return Err(SeamS7AuthorityStoreError::InvalidField {
                field: "token_id",
                reason: "token_id do AuthorityToken Pending não pode ser vazio".into(),
            });
        }
        let mut file = self
            .writer
            .lock()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        let record = SeamS7AuthorityWalRecord::Pending {
            authority: authority.clone(),
        };
        Self::append_records_fsync(&mut file, &[record])?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        guard.insert(authority.token_id.clone(), authority);
        Ok(())
    }

    fn abort_pending(&self, token_id: &str, reason: &str) -> Result<(), SeamS7AuthorityStoreError> {
        if token_id.trim().is_empty() {
            return Err(SeamS7AuthorityStoreError::InvalidField {
                field: "token_id",
                reason: "token_id para abort_pending não pode ser vazio".into(),
            });
        }
        let mut file = self
            .writer
            .lock()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        let record = SeamS7AuthorityWalRecord::Aborted {
            token_id: token_id.to_owned(),
            reason: reason.to_owned(),
        };
        Self::append_records_fsync(&mut file, &[record])?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        guard.remove(token_id);
        Ok(())
    }

    fn record_published(
        &self,
        authority: PublishedSeamS7Authority,
    ) -> Result<(), SeamS7AuthorityStoreError> {
        if authority.token_id.trim().is_empty() {
            return Err(SeamS7AuthorityStoreError::InvalidField {
                field: "token_id",
                reason: "token_id do AuthorityToken não pode ser vazio".into(),
            });
        }
        let mut file = self
            .writer
            .lock()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        let record = SeamS7AuthorityWalRecord::Published {
            authority: authority.clone(),
        };
        Self::append_records_fsync(&mut file, &[record])?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        guard.insert(authority.token_id.clone(), authority);
        Ok(())
    }

    fn record_revoked(
        &self,
        token_id: &str,
        revoked_at_unix: i64,
        tx_hash: &str,
    ) -> Result<(), SeamS7AuthorityStoreError> {
        if token_id.trim().is_empty() {
            return Err(SeamS7AuthorityStoreError::InvalidField {
                field: "token_id",
                reason: "token_id para revogação não pode ser vazio".into(),
            });
        }
        let mut file = self
            .writer
            .lock()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        let record = SeamS7AuthorityWalRecord::Revoked {
            token_id: token_id.to_owned(),
            revoked_at_unix,
            tx_hash: tx_hash.to_owned(),
        };
        Self::append_records_fsync(&mut file, &[record])?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        guard.remove(token_id);
        Ok(())
    }

    fn list_active(&self) -> Result<Vec<PublishedSeamS7Authority>, SeamS7AuthorityStoreError> {
        let guard = self
            .active
            .read()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        Ok(guard.values().cloned().collect())
    }

    fn prune_expired(&self, now_unix: u64) -> Result<usize, SeamS7AuthorityStoreError> {
        let mut file = self
            .writer
            .lock()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        let expired_ids: Vec<String> = {
            let guard = self
                .active
                .read()
                .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
            guard
                .iter()
                .filter(|(_, authority)| authority.expires_at <= now_unix)
                .map(|(id, _)| id.clone())
                .collect()
        };
        if expired_ids.is_empty() {
            return Ok(0);
        }
        let revoked_at_unix = i64::try_from(now_unix).unwrap_or(i64::MAX);
        let records: Vec<SeamS7AuthorityWalRecord> = expired_ids
            .iter()
            .map(|token_id| SeamS7AuthorityWalRecord::Revoked {
                token_id: token_id.clone(),
                revoked_at_unix,
                tx_hash: "expired".into(),
            })
            .collect();
        Self::append_records_fsync(&mut file, &records)?;
        let mut guard = self
            .active
            .write()
            .map_err(|_| SeamS7AuthorityStoreError::LockPoisoned)?;
        for token_id in &expired_ids {
            guard.remove(token_id);
        }
        Ok(expired_ids.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_lease_distributor::OnChainOperationalEnvelope;

    fn sample_authority(token_id: &str, expires_at: u64) -> PublishedSeamS7Authority {
        PublishedSeamS7Authority {
            token_id: token_id.to_owned(),
            proposal_hash: [0x11; 32],
            model_id: [0x22; 32],
            message_hash: [0x33; 32],
            signer_key: [0x44; 32],
            commit_certificate_digest: [0x55; 32],
            expires_at,
            prereg_refutation_hash: [0x66; 32],
            envelope: OnChainOperationalEnvelope {
                model_id: [0x22; 32],
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0x77; 32],
            },
            tx_hash: "0x01".into(),
        }
    }

    #[test]
    fn derive_seam_s7_authority_wal_path_appends_expected_suffix() {
        let audit_path = Path::new("/tmp/arkhe-audit.ndjson");
        assert_eq!(
            derive_seam_s7_authority_wal_path(audit_path),
            PathBuf::from("/tmp/arkhe-audit.ndjson.seam_s7.wal.ndjson")
        );
    }

    #[test]
    fn wal_seam_s7_authority_store_persists_publish_and_revoke_across_reopen() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-seam-s7-unit-{}-{}.seam_s7.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let auth = sample_authority("tok-s7-1", 10_000);
        {
            let store = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            store.record_published(auth.clone()).unwrap();
            assert_eq!(store.list_active().unwrap(), vec![auth.clone()]);
        }
        {
            let reopened = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            assert_eq!(reopened.list_active().unwrap(), vec![auth.clone()]);
            reopened
                .record_revoked(&auth.token_id, 5_000, "0xrev01")
                .unwrap();
            assert!(reopened.list_active().unwrap().is_empty());
        }
        {
            let reopened_after_revoke = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            assert!(reopened_after_revoke.list_active().unwrap().is_empty());
        }
        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_seam_s7_authority_store_fails_closed_on_corrupted_line() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-seam-s7-corrupt-{}-{}.seam_s7.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::write(&wal_path, "{\"kind\":\"published\",\"broken\":true\n").unwrap();
        let err = WalSeamS7AuthorityStore::open(wal_path.clone())
            .err()
            .expect("linha corrompida no WAL Seam S7 deve falhar fechado");
        assert!(
            matches!(err, SeamS7AuthorityStoreError::CorruptedWal(_)),
            "esperado CorruptedWal, obtido: {err:?}"
        );
        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_seam_s7_authority_store_prune_expired_preserves_unexpired_tokens() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-seam-s7-prune-{}-{}.seam_s7.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let expired = sample_authority("tok-expired", 100);
        let valid = sample_authority("tok-valid", 500);
        {
            let store = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            store.record_published(expired).unwrap();
            store.record_published(valid.clone()).unwrap();
            let removed = store.prune_expired(200).unwrap();
            assert_eq!(removed, 1);
            assert_eq!(store.list_active().unwrap(), vec![valid.clone()]);
        }
        {
            let reopened = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            assert_eq!(reopened.list_active().unwrap(), vec![valid]);
        }
        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_seam_s7_authority_store_persists_pending_promotes_to_published_and_handles_abort_across_reopen(
    ) {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-seam-s7-pending-{}-{}.seam_s7.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let mut pending_confirm = sample_authority("tok-s7-pending-confirm", 10_000);
        pending_confirm.tx_hash = String::new();
        let mut confirmed = pending_confirm.clone();
        confirmed.tx_hash = "0xconfirmed01".into();

        let mut pending_abort = sample_authority("tok-s7-pending-abort", 10_000);
        pending_abort.tx_hash = String::new();

        {
            let store = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            // Validação fail-closed de token_id vazio.
            let mut empty_id = pending_confirm.clone();
            empty_id.token_id = "   ".into();
            assert!(matches!(
                store.record_pending(empty_id),
                Err(SeamS7AuthorityStoreError::InvalidField {
                    field: "token_id",
                    ..
                })
            ));
            assert!(matches!(
                store.abort_pending(" ", "rpc_failed"),
                Err(SeamS7AuthorityStoreError::InvalidField {
                    field: "token_id",
                    ..
                })
            ));

            // 1. Grava ambos como Pending antes de publicar on-chain.
            store.record_pending(pending_confirm.clone()).unwrap();
            store.record_pending(pending_abort.clone()).unwrap();
            assert_eq!(
                store.list_active().unwrap(),
                vec![pending_abort.clone(), pending_confirm.clone()]
            );
        }

        // 2. Simula reinício/crash antes da confirmação: ambos os Pending permanecem visíveis.
        {
            let reopened = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            assert_eq!(
                reopened.list_active().unwrap(),
                vec![pending_abort.clone(), pending_confirm.clone()]
            );
            // Promove o primeiro para Published e aborta o segundo.
            reopened.record_published(confirmed.clone()).unwrap();
            reopened
                .abort_pending(&pending_abort.token_id, "onchain_rpc_error")
                .unwrap();
            assert_eq!(reopened.list_active().unwrap(), vec![confirmed.clone()]);
        }

        // 3. Reidratação após promoção + abort preserva apenas o confirmado com tx_hash final.
        {
            let reopened_final = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            assert_eq!(reopened_final.list_active().unwrap(), vec![confirmed]);
        }

        // 4. Disciplina F0.1: deny_unknown_fields rejeita campos desconhecidos em Pending e Aborted.
        assert!(serde_json::from_str::<SeamS7AuthorityWalRecord>(
            r#"{"kind":"aborted","token_id":"tok-1","reason":"err","extra":true}"#
        )
        .is_err());

        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn durability_profile_rejects_local_wal_for_f3_in_replicated_control_plane() {
        assert_eq!(
            DurabilityProfile::parse_str("single_node_dev").unwrap(),
            DurabilityProfile::SingleNodeDev
        );
        assert_eq!(
            DurabilityProfile::parse_str("replicated_control_plane").unwrap(),
            DurabilityProfile::ReplicatedControlPlane
        );
        assert!(matches!(
            DurabilityProfile::parse_str("invalid_profile"),
            Err(DurabilityPolicyError::InvalidProfileEnv(_))
        ));

        // SingleNodeDev aceita WAL_fsync_local; ReplicatedControlPlane aceita ReplicatedQuorum.
        assert!(DurabilityProfile::SingleNodeDev
            .validate_local_wal_for_f3("WalQuarantineLedgerStore")
            .is_ok());
        assert!(DurabilityProfile::ReplicatedControlPlane
            .validate_backend(
                DurabilityBackend::ReplicatedQuorum,
                FailureClass::F3,
                "WalQuarantineLedgerStore"
            )
            .is_ok());

        // ReplicatedControlPlane rejeita WAL_fsync_local isolado para classe de falha F3.
        let err = DurabilityProfile::ReplicatedControlPlane
            .validate_local_wal_for_f3("WalQuarantineLedgerStore")
            .expect_err("ReplicatedControlPlane deve rejeitar WAL_fsync_local para F3");
        assert!(matches!(
            err,
            DurabilityPolicyError::LocalWalRejectedForF3 {
                profile: DurabilityProfile::ReplicatedControlPlane,
                failure_class: FailureClass::F3,
                ..
            }
        ));
        assert!(err.to_string().contains(WAL_FSYNC_LOCAL_BACKEND));
        assert!(err.to_string().contains("F3"));

        let q_err = WalQuarantineLedgerStore::open_ephemeral_with_profile(
            DurabilityProfile::ReplicatedControlPlane,
        )
        .err()
        .expect("WalQuarantineLedgerStore deve rejeitar ReplicatedControlPlane");
        assert!(q_err.to_string().contains(WAL_FSYNC_LOCAL_BACKEND));

        let s7_err = WalSeamS7AuthorityStore::open_ephemeral_with_profile(
            DurabilityProfile::ReplicatedControlPlane,
        )
        .err()
        .expect("WalSeamS7AuthorityStore deve rejeitar ReplicatedControlPlane");
        assert!(s7_err.to_string().contains(WAL_FSYNC_LOCAL_BACKEND));
    }

    fn sample_order_snapshot(
        order_id: &str,
        issued_at_unix: i64,
        expires_at_unix: i64,
    ) -> QuarantineOrderSnapshot {
        QuarantineOrderSnapshot {
            protocol_version: "arkhe.federation.v1".into(),
            order_id: order_id.to_owned(),
            issuer_hub_id: "hub-primary".into(),
            region_id: "sa-east-1".into(),
            reason: format!("reason-for-{order_id}"),
            coherence_score_e6: 0,
            threshold_e6: 1_000_000,
            issued_at_unix,
            expires_at_unix,
            canonical_digest_hex: "aa".repeat(32),
            signer_public_key_hex: "bb".repeat(32),
            signature_hex: "cc".repeat(64),
            ood_hold_state: 2,
        }
    }

    #[test]
    fn wal_quarantine_ledger_secondary_index_persists_exact_instance_and_rehydrates() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-quarantine-index-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let now = 1_760_000_000;
        let receipt_digest = "dd".repeat(32);

        {
            let store = WalQuarantineLedgerStore::open(wal_path.clone()).unwrap();
            // 1. Ordem Commit para "node-10" (válida até now + 300).
            store
                .prepare_for_instance(
                    sample_order_snapshot("q-node-10", now, now + 300),
                    vec!["plane:p2p".into()],
                    Some("node-10".into()),
                    now,
                )
                .unwrap();
            store
                .transition(
                    "q-node-10",
                    EffectLedgerState::Execute,
                    vec!["plane:p2p".into()],
                    vec![],
                    None,
                    None,
                    now,
                )
                .unwrap();
            store
                .transition(
                    "q-node-10",
                    EffectLedgerState::Commit,
                    vec![],
                    vec!["plane:p2p".into()],
                    Some(receipt_digest.clone()),
                    None,
                    now,
                )
                .unwrap();

            // 2. Ordem Compensate para "node-compensated" deve sair do índice.
            store
                .prepare_for_instance(
                    sample_order_snapshot("q-comp", now, now + 300),
                    vec!["plane:p2p".into()],
                    Some("node-compensated".into()),
                    now,
                )
                .unwrap();
            store
                .transition(
                    "q-comp",
                    EffectLedgerState::Compensate,
                    vec![],
                    vec![],
                    None,
                    Some("cleared".into()),
                    now,
                )
                .unwrap();

            // 3. Ordem em NFD ("node-e\u{0301}") deve normalizar para NFC e casar com NFC.
            store
                .prepare_for_instance(
                    sample_order_snapshot("q-nfc", now, now + 300),
                    vec!["plane:p2p".into()],
                    Some("node-e\u{0301}".into()),
                    now,
                )
                .unwrap();

            // 4. target_instance_id vazio deve falhar fechado.
            assert!(store
                .prepare_for_instance(
                    sample_order_snapshot("q-empty", now, now + 300),
                    vec![],
                    Some("   ".into()),
                    now,
                )
                .is_err());
        }

        // Reabrir o WAL (simulação de reinício) e validar reidratação do índice secundário.
        let reopened = WalQuarantineLedgerStore::open(wal_path.clone()).unwrap();
        assert_eq!(
            reopened
                .active_entries_for_instance("node-10", now + 100)
                .unwrap()
                .len(),
            1
        );
        // Sem colisão de prefixo: "node-1" não casa com "node-10".
        assert!(reopened
            .active_entries_for_instance("node-1", now + 100)
            .unwrap()
            .is_empty());
        // Commit expirado retorna vazio.
        assert!(reopened
            .active_entries_for_instance("node-10", now + 300)
            .unwrap()
            .is_empty());
        // Compensate foi removido do índice.
        assert!(reopened
            .active_entries_for_instance("node-compensated", now + 100)
            .unwrap()
            .is_empty());
        // Entrada não terminal (Prepare) em NFD/NFC permanece ativa mesmo após expires_at_unix.
        assert_eq!(
            reopened
                .active_entries_for_instance("node-\u{00e9}", now + 999)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            reopened
                .active_entries_for_instance("node-e\u{0301}", now + 999)
                .unwrap()
                .len(),
            1
        );

        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_quarantine_ledger_rejects_non_nfc_target_instance_id_on_replay() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-quarantine-non-nfc-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let order_id = "q-bad-nfc".to_owned();
        let bad_entry = QuarantineLedgerEntry {
            order_id: order_id.clone(),
            operation_id: quarantine_operation_id_hex(&order_id),
            state: EffectLedgerState::Prepare,
            fence: 1,
            pending_peer_hub_ids: vec![],
            acked_peer_hub_ids: vec![],
            order: sample_order_snapshot(&order_id, 1_760_000_000, 1_760_000_300),
            target_instance_id: Some("node-e\u{0301}".into()),
            receipt_digest: None,
            reason: None,
            updated_at_unix: 1_760_000_000,
        };
        let line = serde_json::to_string(&QuarantineWalRecord::Prepare { entry: bad_entry })
            .expect("serialização de registro corrompido");
        std::fs::write(&wal_path, format!("{line}\n")).unwrap();

        let err = WalQuarantineLedgerStore::open(wal_path.clone())
            .err()
            .expect("WAL com target_instance_id fora de NFC deve falhar fechado");
        assert!(
            matches!(err, QuarantineLedgerError::CorruptedWal(_)),
            "esperado CorruptedWal, recebido: {err:?}"
        );
        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn append_failure_truncates_partial_tail_back_to_pre_append_len() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-quarantine-rollback-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let now = 1_760_000_000i64;
        {
            let store = WalQuarantineLedgerStore::open(wal_path.clone())
                .expect("abertura inicial do WAL de quarentena deve suceder");
            store
                .prepare_for_instance(
                    sample_order_snapshot("q-rollback-base", now, now + 300),
                    vec!["plane:p2p".into()],
                    Some("node-rollback".into()),
                    now,
                )
                .expect("registro inicial no WAL deve suceder");
        }

        let pre_append_len = std::fs::metadata(&wal_path)
            .expect("leitura de metadados pré-append")
            .len();
        assert!(
            pre_append_len > 0,
            "WAL deve conter registro inicial válido antes da falha simulada"
        );

        let mut file = OpenOptions::new()
            .append(true)
            .open(&wal_path)
            .expect("abertura em modo append para simular falha parcial");
        let err = append_bytes_fsync_with_rollback_inner(
            &mut file,
            b"{\"kind\":\"prepare\",\"partial_tail\":true",
            |f, buf| {
                f.write_all(&buf[..12])
                    .expect("escrita parcial simulada deve gravar prefixo sujo");
                f.flush()
                    .expect("flush da escrita parcial simulada deve suceder");
                Err("falha simulada de write/sync no WAL".into())
            },
        )
        .expect_err("falha simulada de write/sync deve retornar Err");
        assert!(
            err.contains("falha simulada"),
            "mensagem de erro inesperada: {err}"
        );
        drop(file);

        let post_rollback_len = std::fs::metadata(&wal_path)
            .expect("leitura de metadados pós-rollback")
            .len();
        assert_eq!(
            post_rollback_len, pre_append_len,
            "rollback deve truncar cauda parcial exatamente de volta para pre_append_len"
        );

        let reopened = WalQuarantineLedgerStore::open(wal_path.clone())
            .expect("WAL deve reabrir intacto após rollback da cauda parcial");
        let active = reopened
            .active_entries_for_instance("node-rollback", now + 10)
            .expect("consulta pós-rollback deve suceder");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].order_id, "q-rollback-base");

        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_quarantine_ledger_secondary_index_poisoning_triggers_err_db_asi_index_table_drift() {
        let wal_path = env::temp_dir().join(format!(
            "arkhe-quarantine-index-drift-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let now = 1_760_000_000i64;
        let store = WalQuarantineLedgerStore::open(wal_path.clone())
            .expect("abertura inicial do WAL de quarentena deve suceder");

        store
            .prepare_for_instance(
                sample_order_snapshot("q-victim-1", now, now + 300),
                vec!["plane:p2p".into()],
                Some("node-victim".into()),
                now,
            )
            .expect("preparo de ordem para node-victim deve suceder");
        store
            .prepare_for_instance(
                sample_order_snapshot("q-other-1", now, now + 300),
                vec!["plane:p2p".into()],
                Some("node-other".into()),
                now,
            )
            .expect("preparo de ordem para node-other deve suceder");
        store
            .prepare_for_instance(
                sample_order_snapshot("q-comp-1", now, now + 300),
                vec!["plane:p2p".into()],
                Some("node-victim".into()),
                now,
            )
            .expect("preparo de ordem compensada deve suceder");
        store
            .transition(
                "q-comp-1",
                EffectLedgerState::Compensate,
                vec![],
                vec![],
                None,
                Some("cleared".into()),
                now,
            )
            .expect("transição para Compensate deve suceder");

        // Baseline íntegro: índice secundário equivale exatamente à tabela autoritativa.
        let baseline = store
            .active_entries_for_instance("node-victim", now + 10)
            .expect("consulta íntegra deve suceder antes do envenenamento");
        assert_eq!(baseline.len(), 1);
        assert_eq!(baseline[0].order_id, "q-victim-1");

        // 1. Envenenamento cruzado: injetar order_id pertencente a outra instância no índice.
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .entry("node-victim".into())
                .or_default()
                .insert("q-other-1".into());
        }
        let cross_err = store
            .active_entries_for_instance("node-victim", now + 10)
            .expect_err("envenenamento cruzado no índice secundário deve falhar fechado");
        assert!(
            matches!(cross_err, QuarantineLedgerError::IndexTableDrift(_)),
            "esperado IndexTableDrift para envenenamento cruzado, obtido: {cross_err:?}"
        );
        assert!(
            cross_err
                .to_string()
                .contains(crate::effect_ledger::ERR_DB_ASI_INDEX_TABLE_DRIFT),
            "mensagem de erro deve conter ERR_DB_ASI_INDEX_TABLE_DRIFT: {cross_err}"
        );
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .get_mut("node-victim")
                .unwrap()
                .remove("q-other-1");
        }

        // 2. Ponteiro fantasma: order_id inexistente na tabela autoritativa.
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .entry("node-victim".into())
                .or_default()
                .insert("q-phantom-999".into());
        }
        let phantom_err = store
            .active_entries_for_instance("node-victim", now + 10)
            .expect_err("ponteiro fantasma no índice secundário deve falhar fechado");
        assert!(
            matches!(phantom_err, QuarantineLedgerError::IndexTableDrift(_)),
            "esperado IndexTableDrift para ponteiro fantasma, obtido: {phantom_err:?}"
        );
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .get_mut("node-victim")
                .unwrap()
                .remove("q-phantom-999");
        }

        // 3. Rejeição de entrada Compensate reinjetada indevidamente no índice secundário.
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .entry("node-victim".into())
                .or_default()
                .insert("q-comp-1".into());
        }
        let comp_err = store
            .active_entries_for_instance("node-victim", now + 10)
            .expect_err("entrada Compensate no índice secundário deve falhar fechado");
        assert!(
            matches!(comp_err, QuarantineLedgerError::IndexTableDrift(_)),
            "esperado IndexTableDrift para entrada Compensate indexada, obtido: {comp_err:?}"
        );
        {
            let mut guard = store.published.write().unwrap();
            guard
                .instance_index
                .get_mut("node-victim")
                .unwrap()
                .remove("q-comp-1");
        }

        // 4. Supressão silenciosa: remover entrada ativa do índice secundário (evitando fail-open).
        {
            let mut guard = store.published.write().unwrap();
            guard.instance_index.remove("node-victim");
        }
        let suppressed_err = store
            .active_entries_for_instance("node-victim", now + 10)
            .expect_err("supressão de entrada ativa no índice secundário deve falhar fechado");
        assert!(
            matches!(suppressed_err, QuarantineLedgerError::IndexTableDrift(_)),
            "esperado IndexTableDrift para supressão no índice secundário, obtido: {suppressed_err:?}"
        );
        assert!(
            suppressed_err
                .to_string()
                .contains(crate::effect_ledger::ERR_DB_ASI_INDEX_TABLE_DRIFT),
            "mensagem de erro deve conter ERR_DB_ASI_INDEX_TABLE_DRIFT: {suppressed_err}"
        );

        let _ = std::fs::remove_file(&wal_path);
    }

    #[test]
    fn wal_replay_rejects_duplicate_json_keys_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-fed-wal-strict-json-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // 1. WAL Seam S7 com chave duplicada na linha NDJSON deve falhar como CorruptedWal.
        let seam_wal = dir.join("seam_s7_dup.wal.ndjson");
        std::fs::write(
            &seam_wal,
            "{\"kind\":\"aborted\",\"token_id\":\"tok-1\",\"token_id\":\"tok-2\",\"reason\":\"err\"}\n",
        )
        .unwrap();
        let seam_err = WalSeamS7AuthorityStore::open(seam_wal)
            .err()
            .expect("linha WAL Seam S7 com chave duplicada deve falhar fechado");
        assert!(
            matches!(seam_err, SeamS7AuthorityStoreError::CorruptedWal(_)),
            "esperado CorruptedWal para WAL Seam S7 com chave duplicada, obtido: {seam_err:?}"
        );

        // 2. WAL de quarentena com chave duplicada em registro válido deve falhar como CorruptedWal.
        let quarantine_wal = dir.join("quarantine_dup.wal.ndjson");
        let now = 1_760_000_000i64;
        {
            let store = WalQuarantineLedgerStore::open(quarantine_wal.clone())
                .expect("abertura inicial do WAL de quarentena deve suceder");
            store
                .prepare_for_instance(
                    sample_order_snapshot("q-dup-1", now, now + 300),
                    vec!["plane:p2p".into()],
                    Some("node-dup".into()),
                    now,
                )
                .expect("preparo inicial deve suceder");
        }
        let valid_line = std::fs::read_to_string(&quarantine_wal).unwrap();
        let dup_line = valid_line.replacen("\"fence\":1", "\"fence\":1,\"fence\":1", 1);
        assert_ne!(valid_line, dup_line, "linha WAL deve conter campo fence:1");
        std::fs::write(&quarantine_wal, dup_line).unwrap();
        let q_err = WalQuarantineLedgerStore::open(quarantine_wal)
            .err()
            .expect("linha WAL de quarentena com chave duplicada deve falhar fechado");
        assert!(
            matches!(q_err, QuarantineLedgerError::CorruptedWal(_)),
            "esperado CorruptedWal para WAL de quarentena com chave duplicada, obtido: {q_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
