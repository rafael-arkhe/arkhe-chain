//! Persistência WAL durável de quarentena L10 e helpers de snapshot (`arkhe-runtime`).

use crate::effect_ledger::{QuarantineLedgerEntry, QuarantineLedgerError, QuarantineOrderSnapshot};
use arkhe_federation_proto::NetworkQuarantineOrder;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

/// Converte uma [`NetworkQuarantineOrder`] assinada para [`QuarantineOrderSnapshot`] serializável em WAL.
#[must_use]
pub fn quarantine_order_to_snapshot(order: &NetworkQuarantineOrder) -> QuarantineOrderSnapshot {
    crate::federation::quarantine_order_to_snapshot_impl(order)
}

/// Reconstrói uma [`NetworkQuarantineOrder`] assinada a partir de um [`QuarantineOrderSnapshot`] persistido.
pub fn quarantine_order_from_snapshot(
    snapshot: &QuarantineOrderSnapshot,
) -> Result<NetworkQuarantineOrder, QuarantineLedgerError> {
    crate::federation::quarantine_order_from_snapshot_impl(snapshot)
}

/// Deriva o caminho determinístico do WAL durável de quarentena L10 a partir do
/// `correlated_audit_path` configurado.
#[must_use]
pub fn derive_quarantine_ledger_path(audit_path: &Path) -> PathBuf {
    crate::federation::derive_quarantine_ledger_path_impl(audit_path)
}

/// Implementação durável em disco/WAL (NDJSON append-only com `flush` + `sync_data` / `fsync`)
/// da interface [`crate::effect_ledger::QuarantineLedgerStore`], com actor de escrita dedicado em thread bloqueante
/// dono de um único descritor de arquivo aberto em modo append e canal limitado com backpressure.
pub struct WalQuarantineLedgerStore {
    pub(crate) path: PathBuf,
    pub(crate) remove_on_drop: bool,
    pub(crate) entries: Arc<RwLock<BTreeMap<String, QuarantineLedgerEntry>>>,
    pub(crate) writer_tx: Option<tokio::sync::mpsc::Sender<crate::federation::WalBatchRequest>>,
    pub(crate) writer_handle: Option<std::thread::JoinHandle<()>>,
}
