//! Tipos e contratos do ator escritor SQLite WAL e do pool de leitores para o gateway Solana Swap.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use arkhe_kernel::solana_swap_sqlite::{
    AppendedReceipt, AuthConsumeStatus, IdempotentSettlementOutcome, SolanaSwapMmrSnapshot,
    SqliteSolanaSwapStore, SwapSettlementPhase,
};

pub(crate) const DEFAULT_WRITER_QUEUE_CAPACITY: usize = 256;
pub(crate) const DEFAULT_READER_POOL_SIZE: usize = 8;

pub(crate) enum SolanaSwapWriterCmd {
    Consume0xResponseOnce {
        response_sig_digest: String,
        key_id: String,
        created_at: i64,
        consumed_at: i64,
        reply: tokio::sync::oneshot::Sender<Result<bool, String>>,
    },
    RecordIssuedAuthorization {
        auth_id: String,
        message_sha256: String,
        message_blake3: String,
        expires_at: i64,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    AppendReceipt {
        receipt_id: String,
        leaf_json: Vec<u8>,
        signature_hex: String,
        verdict: String,
        final_outcome: String,
        reply: tokio::sync::oneshot::Sender<Result<AppendedReceipt, String>>,
    },
    ConsumeAuthorizationOnce {
        auth_id: String,
        received_sha256: String,
        received_blake3: String,
        now: i64,
        reply: tokio::sync::oneshot::Sender<Result<AuthConsumeStatus, String>>,
    },
    RecordSigningBoundaryEvent {
        auth_id: String,
        accepted: bool,
        reject_code: Option<String>,
        received_sha256: String,
        received_blake3: String,
        recorded_at: i64,
        reply: tokio::sync::oneshot::Sender<Result<u64, String>>,
    },
    RecordOnchainConfirmation {
        receipt_id: String,
        tx_signature: String,
        slot: u64,
        confirmation_status: String,
        reconciliation_status: String,
        report_json: Vec<u8>,
        signature_hex: String,
        recorded_at: i64,
        reply: tokio::sync::oneshot::Sender<Result<bool, String>>,
    },
    UpsertIdempotentSettlement {
        idempotency_key: String,
        receipt_id: String,
        tx_signature: String,
        phase: SwapSettlementPhase,
        now_unix_seconds: i64,
        last_error: Option<String>,
        reply: tokio::sync::oneshot::Sender<Result<IdempotentSettlementOutcome, String>>,
    },
    RecordReconciliationAttempt {
        receipt_id: String,
        phase: SwapSettlementPhase,
        last_error: Option<String>,
        now_unix_seconds: i64,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

#[derive(Debug)]
pub(crate) enum WriterDispatchError {
    Overloaded,
    Closed,
    Store(String),
}

impl std::fmt::Display for WriterDispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overloaded => write!(f, "writer queue overloaded"),
            Self::Closed => write!(f, "writer actor shut down"),
            Self::Store(msg) => write!(f, "store error: {msg}"),
        }
    }
}

pub(crate) struct SolanaSwapWriterHandle {
    actor: crate::sqlite_actor::SqliteWriterActor<SolanaSwapWriterCmd>,
}

impl SolanaSwapWriterHandle {
    pub(crate) fn spawn(
        store: SqliteSolanaSwapStore,
        mmr_snapshot: Arc<RwLock<SolanaSwapMmrSnapshot>>,
        mmr_leaf_count_tx: tokio::sync::watch::Sender<u64>,
        queue_capacity: usize,
    ) -> Self {
        let actor = crate::sqlite_actor::SqliteWriterActor::spawn(
            "arkhe-solana-swap-writer",
            queue_capacity,
            store,
            move |store, cmd| match cmd {
                SolanaSwapWriterCmd::Consume0xResponseOnce {
                    response_sig_digest,
                    key_id,
                    created_at,
                    consumed_at,
                    reply,
                } => {
                    let res = store.consume_0x_response_once(
                        &response_sig_digest,
                        &key_id,
                        created_at,
                        consumed_at,
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::RecordIssuedAuthorization {
                    auth_id,
                    message_sha256,
                    message_blake3,
                    expires_at,
                    reply,
                } => {
                    let res = store.record_issued_authorization(
                        &auth_id,
                        &message_sha256,
                        &message_blake3,
                        expires_at,
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::AppendReceipt {
                    receipt_id,
                    leaf_json,
                    signature_hex,
                    verdict,
                    final_outcome,
                    reply,
                } => {
                    let res = store.append_receipt(
                        &receipt_id,
                        &leaf_json,
                        &signature_hex,
                        &verdict,
                        &final_outcome,
                    );
                    if let Ok(ref appended) = res {
                        // Estritamente APÓS commit no SQLite: publica folha no snapshot de leitura MMR
                        // e avança a marca d'água para que leitores nunca observem skew.
                        if let Ok(mut guard) = mmr_snapshot.write() {
                            let _ = guard.append_leaf(appended.leaf_digest);
                        }
                        mmr_leaf_count_tx.send_replace(appended.leaf_count);
                    }
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::ConsumeAuthorizationOnce {
                    auth_id,
                    received_sha256,
                    received_blake3,
                    now,
                    reply,
                } => {
                    let res = store.consume_authorization_once(
                        &auth_id,
                        &received_sha256,
                        &received_blake3,
                        now,
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::RecordSigningBoundaryEvent {
                    auth_id,
                    accepted,
                    reject_code,
                    received_sha256,
                    received_blake3,
                    recorded_at,
                    reply,
                } => {
                    let res = store.record_signing_boundary_event(
                        &auth_id,
                        accepted,
                        reject_code.as_deref(),
                        &received_sha256,
                        &received_blake3,
                        recorded_at,
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::RecordOnchainConfirmation {
                    receipt_id,
                    tx_signature,
                    slot,
                    confirmation_status,
                    reconciliation_status,
                    report_json,
                    signature_hex,
                    recorded_at,
                    reply,
                } => {
                    let res = store.record_onchain_confirmation(
                        &receipt_id,
                        &tx_signature,
                        slot,
                        &confirmation_status,
                        &reconciliation_status,
                        &report_json,
                        &signature_hex,
                        recorded_at,
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::UpsertIdempotentSettlement {
                    idempotency_key,
                    receipt_id,
                    tx_signature,
                    phase,
                    now_unix_seconds,
                    last_error,
                    reply,
                } => {
                    let res = store.upsert_idempotent_settlement(
                        &idempotency_key,
                        &receipt_id,
                        &tx_signature,
                        phase,
                        now_unix_seconds,
                        last_error.as_deref(),
                    );
                    let _ = reply.send(res);
                }
                SolanaSwapWriterCmd::RecordReconciliationAttempt {
                    receipt_id,
                    phase,
                    last_error,
                    now_unix_seconds,
                    reply,
                } => {
                    let res = store.record_reconciliation_attempt(
                        &receipt_id,
                        phase,
                        last_error.as_deref(),
                        now_unix_seconds,
                    );
                    let _ = reply.send(res);
                }
            },
            |store| {
                let _ = store.checkpoint_wal_truncate();
            },
        );

        Self { actor }
    }

    pub(crate) async fn call<T>(
        &self,
        build: impl FnOnce(tokio::sync::oneshot::Sender<Result<T, String>>) -> SolanaSwapWriterCmd,
    ) -> Result<T, WriterDispatchError> {
        self.actor.call(build).await.map_err(|err| match err {
            crate::sqlite_actor::WriterActorError::Overloaded => WriterDispatchError::Overloaded,
            crate::sqlite_actor::WriterActorError::Closed => WriterDispatchError::Closed,
            crate::sqlite_actor::WriterActorError::Inner(msg) => WriterDispatchError::Store(msg),
        })
    }

    pub(crate) async fn shutdown(&self) {
        self.actor.shutdown().await;
    }
}

pub(crate) struct SolanaSwapReaderPool {
    pool: crate::sqlite_actor::SqliteReaderPool<SqliteSolanaSwapStore>,
}

impl SolanaSwapReaderPool {
    pub(crate) fn new(db_path: PathBuf, pool_size: usize) -> Self {
        let pool = crate::sqlite_actor::SqliteReaderPool::new(pool_size, true, move || {
            SqliteSolanaSwapStore::open_read_only(&db_path)
        });
        Self { pool }
    }

    pub(crate) async fn read<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteSolanaSwapStore) -> Result<T, String> + Send + 'static,
    {
        self.pool.read(f).await
    }

    pub(crate) async fn close(&self) {
        self.pool.close().await;
    }
}
