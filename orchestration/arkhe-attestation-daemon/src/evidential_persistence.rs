//! Persistência evidencial isolada: âncora JSONL (`FileAnchorStore`), sincronização de diretório
//! e ator bloqueante dedicado ao SQLite WAL (`synchronous = FULL`).

use arkhe_core::Digest32;

/// Contrato de persistência de âncora executada obrigatoriamente antes do commit no SQLite WAL.
pub trait AnchorPersistence: Send + Sync {
    /// Persiste a âncora criptográfica para `(record_hash, mmr_root, leaf_index)` antes do WAL.
    fn persist_anchor(
        &self,
        record_hash: Digest32,
        mmr_root: Digest32,
        leaf_index: usize,
    ) -> Result<String, String>;

    /// Reconcilia registros de âncora órfãos na inicialização contra o total de folhas
    /// efetivamente comprometidas no SQLite WAL.
    fn reconcile_with_wal_tip(&self, _committed_leaf_count: usize) -> Result<usize, String> {
        Ok(0)
    }
}
