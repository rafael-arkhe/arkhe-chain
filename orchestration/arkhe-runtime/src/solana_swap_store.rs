//! Tipos e contratos do ator escritor SQLite WAL e do pool de leitores para o gateway Solana Swap.

use arkhe_kernel::solana_swap_sqlite::{
    AppendedReceipt, AuthConsumeStatus, IdempotentSettlementOutcome, SqliteSolanaSwapStore,
    SwapSettlementPhase,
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

pub(crate) struct SolanaSwapWriterHandle {
    pub(crate) actor: crate::sqlite_actor::SqliteWriterActor<SolanaSwapWriterCmd>,
}

pub(crate) struct SolanaSwapReaderPool {
    pub(crate) pool: crate::sqlite_actor::SqliteReaderPool<SqliteSolanaSwapStore>,
}
