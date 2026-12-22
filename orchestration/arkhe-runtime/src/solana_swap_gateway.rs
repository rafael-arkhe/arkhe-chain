//! Governed Axum HTTP gateway for the Arkhe x 0x Solana Swap Authorization backend.
//!
//! Enforces all three Arkhe x 0x invariants end-to-end in Rust with zero real transaction
//! signatures and zero network broadcasts:
//! 1. **Invariant 1 (`arkhe_verify_core::rfc9421`)**: verifies RFC 9421 Ed25519 signature,
//!    exact request/response `Content-Digest`, 60-second clock window, and durable SQLite WAL
//!    single-use anti-replay (`consumed_0x_responses`, written ONLY after signature passes).
//! 2. **Invariant 2 (`arkhe_verify_core::solana_swap`)**: parses raw serialized Solana `MessageV0`
//!    wire bytes, verifies Ed25519 ALT snapshot attestations & state context, resolves all
//!    static/ALT accounts by index, decodes every instruction, and applies the server-pinned
//!    [`SolanaSwapPolicy`] (`ELEGÍVEL` | `BLOQUEADO` | `INCONCLUSIVO`).
//! 3. **Invariant 3 (Signing Boundary + Durable MMR Receipts)**: only `ELEGÍVEL` emits a
//!    single-use Ed25519 test authorization bound to SHA-256 and BLAKE3 of the compiled
//!    `MessageV0`. `/v1/solana/swap/signing-boundary` verifies signature, digest binding, and
//!    SQLite single-use consumption BEFORE calling the dry-run key sink (`real_signatures_produced == 0`).
//!    Every decision is signed and committed to SQLite WAL + `rbb::mmr` with offline-verifiable bundles.

use std::collections::BTreeMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_kernel::solana_swap_sqlite::{
    AppendedReceipt, AuthConsumeStatus, IdempotentSettlementOutcome, PendingReconciliationRow,
    ReceiptSummaryRow, SigningBoundaryEventRow, SolanaSwapMmrSnapshot, SolanaSwapStoreStats,
    SqliteSolanaSwapStore, StoredConfirmationRow, StoredReceiptRow, SwapSettlementPhase,
};
use arkhe_l10n::Locale;
use arkhe_verify_core::hash::blake3_256;
use arkhe_verify_core::rbb::mmr::{self, Proof};
use arkhe_verify_core::rfc9421::{
    base64_decode_strict, sha256_hex, verify_0x_http_response, HttpRequestEvidence,
    HttpResponseEvidence, Rfc9421VerificationResult, DEFAULT_0X_TAG, DEFAULT_MAX_AGE_SECONDS,
    DEFAULT_MAX_FUTURE_SKEW_SECONDS,
};
use arkhe_verify_core::solana_swap::{
    base58_decode_32, compile_solana_message_v0, evaluate_message_v0, normalize_raw_0x_payload,
    reconcile_solana_confirmation, AddressLookupTableSnapshot, CompiledMessageV0Artifact,
    EvaluationContext, OnChainConfirmationEvidence, OnChainReconciliationReport, Raw0xSwapPayload,
    SolanaSwapEvaluation, SolanaSwapPolicy, RECON_CONFIRMED_WITHIN_POLICY,
    RECON_INSUFFICIENT_CONFIRMATION, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
    TX_PACKET_SIZE_EXCEEDED, VERDICT_BLOCKED, VERDICT_ELIGIBLE, VERDICT_INCONCLUSIVE,
};
use arkhe_verify_core::swap_guard_program::{
    build_guard_bracket_instructions, is_trusted_spl_token_program, parse_spl_token_account_full,
    GuardError,
};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::http_error::{resolve_locale, HttpApiError};
use crate::solana_swap_upstream::{
    AltObserverSigner, SolanaRpcReadOnlyClient, ZeroXQuoteRequest, ZeroXSwapClient,
};

const AUTH_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-AUTH:v1\0";
const RECEIPT_DOMAIN: &[u8] = b"ARKHE:ZEROX-DECISION-RECEIPT:v1\0";
const CHECKPOINT_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-CHECKPOINT:v1\0";
const CONFIRMATION_DOMAIN: &[u8] = b"ARKHE:SOLANA-SWAP-CONFIRMATION:v1\0";
const MAX_CONCURRENT_SOLANA_RPC_REQUESTS: usize = 8;

pub const SWAP_AUTH_SCHEMA: &str = "arkhe-solana-swap-auth/v1";
pub const SWAP_RECEIPT_SCHEMA: &str = "arkhe-zerox-decision-receipt/v1";
pub const SWAP_CHECKPOINT_SCHEMA: &str = "arkhe-solana-swap-checkpoint/v1";
pub const SWAP_CONFIRMATION_SCHEMA: &str = "arkhe-solana-swap-confirmation/v1";
pub const RUST_SWAP_AUTHORITY: &str = "arkhe-verify-core/solana_swap/v1";
pub const SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT: &str = "SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT";

pub type ClockFn = dyn Fn() -> i64 + Send + Sync;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SwapTestAuthorizationPayload {
    pub schema: String,
    pub mode: String,
    pub authority: String,
    pub auth_id: String,
    pub network: String,
    pub verdict: String,
    pub policy_digest: String,
    pub request_body_sha256: String,
    pub response_body_sha256: String,
    pub compiled_message_sha256: String,
    pub compiled_message_blake3: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedSwapTestAuthorization {
    pub payload: SwapTestAuthorizationPayload,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SwapMmrCheckpointPayload {
    pub schema: String,
    pub profile: String,
    pub network: String,
    pub leaf_count: u64,
    pub root_hex: String,
    pub issued_at: i64,
    pub kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignedSwapMmrCheckpoint {
    pub payload: SwapMmrCheckpointPayload,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapDecisionReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub case_id: String,
    pub provenance: String,
    pub decision_authority: String,
    pub clock_unix_seconds: i64,
    pub policy_digest: String,
    pub policy_verdict: String,
    pub signing_boundary_outcome: String,
    pub final_outcome: String,
    pub reason_code: String,
    pub reason_detail: String,
    pub http_verification: Rfc9421VerificationResult,
    pub evaluation: Option<SolanaSwapEvaluation>,
    pub authorization: Option<SignedSwapTestAuthorization>,
    pub receipt_kid: String,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapOfflineBundle {
    pub schema: String,
    pub receipt_id: String,
    pub leaf_index: u64,
    pub leaf_json_base64: String,
    pub receipt: SolanaSwapDecisionReceipt,
    pub receipt_signature_hex: String,
    pub mmr_proof: Proof,
    pub checkpoint: SignedSwapMmrCheckpoint,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvaluateSwapRequest {
    pub case_id: String,
    pub provenance: String,
    pub request: HttpRequestEvidence,
    pub response: HttpResponseEvidence,
    /// Pre-compiled MessageV0 wire bytes (base64). Optional when `recentBlockhash` is provided,
    /// in which case the backend compiles `MessageV0` natively in Rust.
    #[serde(default)]
    pub compiled_message_base64: Option<String>,
    /// Solana recent blockhash (base58) used for pure-Rust `MessageV0` compilation when
    /// `compiledMessageBase64` is omitted.
    #[serde(default)]
    pub recent_blockhash: Option<String>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompileMessageRequest {
    #[serde(default)]
    pub payer: Option<String>,
    pub recent_blockhash: String,
    #[serde(default)]
    pub response_body_base64: Option<String>,
    #[serde(default)]
    pub swap_instructions_payload: Option<Value>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SplTokenAccountSnapshot {
    pub pubkey: String,
    pub program_owner: String,
    pub data_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WrapWithGuardRequest {
    pub guard_state_pda: String,
    pub recent_blockhash: String,
    #[serde(default)]
    pub response_body_base64: Option<String>,
    #[serde(default)]
    pub swap_instructions_payload: Option<Value>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
    #[serde(default)]
    pub spl_token_accounts: Vec<SplTokenAccountSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SolanaSwapConfirmationReceipt {
    pub schema: String,
    pub receipt_id: String,
    pub auth_id: String,
    pub policy_digest: String,
    pub recorded_at: i64,
    pub receipt_kid: String,
    pub reconciliation: OnChainReconciliationReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedConfirmationReceipt {
    pub receipt: SolanaSwapConfirmationReceipt,
    pub receipt_json_base64: String,
    pub signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvaluateSwapResponse {
    pub receipt_id: String,
    pub provenance: String,
    pub decision_authority: String,
    pub policy_verdict: String,
    pub final_outcome: String,
    pub reason_code: String,
    pub reason_detail: String,
    pub http_signature_valid: bool,
    pub authorization: Option<SignedSwapTestAuthorization>,
    pub receipt: SolanaSwapDecisionReceipt,
    pub receipt_signature_hex: String,
    pub mmr_proof: Proof,
    pub checkpoint: SignedSwapMmrCheckpoint,
    pub test_signer_calls: u64,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningBoundaryRequest {
    pub compiled_message_base64: String,
    pub authorization: SignedSwapTestAuthorization,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeysDocument {
    pub schema: String,
    pub authority: String,
    pub network: String,
    pub policy_digest: String,
    pub auth_key_id: String,
    pub auth_public_key_hex: String,
    pub receipt_key_id: String,
    pub receipt_public_key_hex: String,
    pub checkpoint_key_id: String,
    pub checkpoint_public_key_hex: String,
    pub trusted_0x_key_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListReceiptsQuery {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBoundaryEventsQuery {
    pub auth_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyBundleResponse {
    pub valid: bool,
    pub error: Option<String>,
    pub receipt_id: String,
    pub policy_verdict: String,
    pub provenance: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningBoundaryResponse {
    pub accepted: bool,
    pub signing_boundary_outcome: String,
    pub reject_code: Option<String>,
    pub reject_detail: Option<String>,
    pub received_message_sha256: String,
    pub received_message_blake3: String,
    pub authorized_message_sha256: String,
    pub exact_message_match: bool,
    pub test_signer_calls: u64,
    pub real_signatures_produced: u64,
    pub broadcast_calls: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShadowQuoteAndEvaluateRequest {
    pub case_id: String,
    pub amount_in: u64,
    #[serde(default)]
    pub token_in: Option<String>,
    #[serde(default)]
    pub token_out: Option<String>,
    #[serde(default)]
    pub taker: Option<String>,
    #[serde(default)]
    pub slippage_bps: Option<u32>,
    #[serde(default)]
    pub recent_blockhash: Option<String>,
    #[serde(default)]
    pub fetch_alts: Option<bool>,
    #[serde(default)]
    pub address_lookup_tables: Vec<AddressLookupTableSnapshot>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReconcileRpcRequest {
    pub tx_signature: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrackTransactionRequest {
    pub tx_signature: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReconciliationTickSummary {
    pub checked: usize,
    pub completed: usize,
    pub deferred: usize,
}

/// Contract for an isolated downstream signing boundary (HSM / KMS / enclave).
/// Implementations MUST independently verify `authorization` Ed25519 signature and
/// `compiled_message_sha256` / `compiled_message_blake3` inside the enclave before signing.
pub struct SigningSinkInvocation<'a> {
    pub auth_id: &'a str,
    pub compiled_message_bytes: &'a [u8],
    pub compiled_message_sha256: &'a str,
    pub compiled_message_blake3: &'a str,
    pub authorization: &'a SignedSwapTestAuthorization,
}

#[derive(Debug, Clone)]
pub struct SigningSinkOutcome {
    pub mode_label: String,
    pub real_signature_produced: bool,
}

pub trait IsolatedSigningSink: Send + Sync {
    fn name(&self) -> &'static str;
    fn accept_authorized_message(
        &self,
        invocation: &SigningSinkInvocation<'_>,
    ) -> Result<SigningSinkOutcome, String>;
}

/// Default fail-safe dry-run signing sink: NEVER signs a real Solana transaction and NEVER broadcasts.
#[derive(Debug, Default)]
pub struct DryRunSigningSink;

impl IsolatedSigningSink for DryRunSigningSink {
    fn name(&self) -> &'static str {
        "dry-run-sink"
    }

    fn accept_authorized_message(
        &self,
        invocation: &SigningSinkInvocation<'_>,
    ) -> Result<SigningSinkOutcome, String> {
        if invocation.compiled_message_sha256
            != invocation.authorization.payload.compiled_message_sha256
            || invocation.compiled_message_blake3
                != invocation.authorization.payload.compiled_message_blake3
        {
            return Err("sink invariant failed: message digest mismatch".to_string());
        }
        Ok(SigningSinkOutcome {
            mode_label: "ACCEPTED_DRY_RUN".to_string(),
            real_signature_produced: false,
        })
    }
}

const DEFAULT_WRITER_QUEUE_CAPACITY: usize = 256;
const DEFAULT_READER_POOL_SIZE: usize = 8;

enum SolanaSwapWriterCmd {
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
enum WriterDispatchError {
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

struct SolanaSwapWriterHandle {
    actor: crate::sqlite_actor::SqliteWriterActor<SolanaSwapWriterCmd>,
}

impl SolanaSwapWriterHandle {
    fn spawn(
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
                        // Strictly AFTER SQLite commit: publish leaf to MMR read snapshot
                        // and advance the watch watermark so readers never observe skew.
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

    async fn call<T>(
        &self,
        build: impl FnOnce(tokio::sync::oneshot::Sender<Result<T, String>>) -> SolanaSwapWriterCmd,
    ) -> Result<T, WriterDispatchError> {
        self.actor.call(build).await.map_err(|err| match err {
            crate::sqlite_actor::WriterActorError::Overloaded => WriterDispatchError::Overloaded,
            crate::sqlite_actor::WriterActorError::Closed => WriterDispatchError::Closed,
            crate::sqlite_actor::WriterActorError::Inner(msg) => WriterDispatchError::Store(msg),
        })
    }

    async fn shutdown(&self) {
        self.actor.shutdown().await;
    }
}

struct SolanaSwapReaderPool {
    pool: crate::sqlite_actor::SqliteReaderPool<SqliteSolanaSwapStore>,
}

impl SolanaSwapReaderPool {
    fn new(db_path: PathBuf, pool_size: usize) -> Self {
        let pool = crate::sqlite_actor::SqliteReaderPool::new(pool_size, true, move || {
            SqliteSolanaSwapStore::open_read_only(&db_path)
        });
        Self { pool }
    }

    async fn read<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteSolanaSwapStore) -> Result<T, String> + Send + 'static,
    {
        self.pool.read(f).await
    }

    async fn close(&self) {
        self.pool.close().await;
    }
}

pub struct SolanaSwapGatewayState {
    // Drop readers before writer so WAL read marks are released prior to truncation.
    readers: SolanaSwapReaderPool,
    writer: SolanaSwapWriterHandle,
    mmr_snapshot: Arc<RwLock<SolanaSwapMmrSnapshot>>,
    mmr_leaf_count_rx: tokio::sync::watch::Receiver<u64>,
    pub token: String,
    /// Server-pinned policy; clients cannot override caps or trust anchors.
    pub policy: SolanaSwapPolicy,
    /// Server-pinned external 0x Ed25519 keys (official or test-fixture).
    pub trusted_0x_keys: BTreeMap<String, [u8; 32]>,
    pub max_0x_age_seconds: i64,
    pub auth_ttl_seconds: i64,
    pub auth_key_id: String,
    pub auth_signer: SigningKey,
    pub receipt_key_id: String,
    pub receipt_signer: SigningKey,
    pub checkpoint_key_id: String,
    pub checkpoint_signer: SigningKey,
    pub clock: Arc<ClockFn>,
    pub zerox_client: Option<ZeroXSwapClient>,
    pub solana_rpc: Option<SolanaRpcReadOnlyClient>,
    pub signing_sink: Arc<dyn IsolatedSigningSink>,
    pub test_signer_calls: AtomicU64,
    pub real_signatures_produced: AtomicU64,
    pub broadcast_calls: AtomicU64,
}

impl SolanaSwapGatewayState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: SqliteSolanaSwapStore,
        token: impl Into<String>,
        policy: SolanaSwapPolicy,
        trusted_0x_keys: BTreeMap<String, [u8; 32]>,
        auth_key_id: impl Into<String>,
        auth_signer: SigningKey,
        receipt_key_id: impl Into<String>,
        receipt_signer: SigningKey,
        checkpoint_key_id: impl Into<String>,
        checkpoint_signer: SigningKey,
        clock: Arc<ClockFn>,
    ) -> Self {
        Self::new_with_queue_capacity(
            store,
            token,
            policy,
            trusted_0x_keys,
            auth_key_id,
            auth_signer,
            receipt_key_id,
            receipt_signer,
            checkpoint_key_id,
            checkpoint_signer,
            clock,
            DEFAULT_WRITER_QUEUE_CAPACITY,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_queue_capacity(
        store: SqliteSolanaSwapStore,
        token: impl Into<String>,
        policy: SolanaSwapPolicy,
        trusted_0x_keys: BTreeMap<String, [u8; 32]>,
        auth_key_id: impl Into<String>,
        auth_signer: SigningKey,
        receipt_key_id: impl Into<String>,
        receipt_signer: SigningKey,
        checkpoint_key_id: impl Into<String>,
        checkpoint_signer: SigningKey,
        clock: Arc<ClockFn>,
        writer_queue_capacity: usize,
    ) -> Self {
        let db_path = store.db_path().to_path_buf();
        let initial_mmr = store.mmr_snapshot();
        let initial_leaf_count = initial_mmr.leaf_count();
        let mmr_snapshot = Arc::new(RwLock::new(initial_mmr));
        let (mmr_leaf_count_tx, mmr_leaf_count_rx) =
            tokio::sync::watch::channel(initial_leaf_count);
        let writer = SolanaSwapWriterHandle::spawn(
            store,
            mmr_snapshot.clone(),
            mmr_leaf_count_tx,
            writer_queue_capacity,
        );
        let readers = SolanaSwapReaderPool::new(db_path, DEFAULT_READER_POOL_SIZE);

        Self {
            readers,
            writer,
            mmr_snapshot,
            mmr_leaf_count_rx,
            token: token.into(),
            policy,
            trusted_0x_keys,
            max_0x_age_seconds: DEFAULT_MAX_AGE_SECONDS,
            auth_ttl_seconds: 60,
            auth_key_id: auth_key_id.into(),
            auth_signer,
            receipt_key_id: receipt_key_id.into(),
            receipt_signer,
            checkpoint_key_id: checkpoint_key_id.into(),
            checkpoint_signer,
            clock,
            zerox_client: None,
            solana_rpc: None,
            signing_sink: Arc::new(DryRunSigningSink),
            test_signer_calls: AtomicU64::new(0),
            real_signatures_produced: AtomicU64::new(0),
            broadcast_calls: AtomicU64::new(0),
        }
    }

    /// Gracefully closes pooled read-only connections, drains queued SQLite writer
    /// commands, truncates the WAL file, and joins the writer OS thread.
    pub async fn shutdown(&self) {
        self.readers.close().await;
        self.writer.shutdown().await;
    }

    fn mmr_summary(&self) -> Result<(u64, Option<String>), String> {
        let guard = self
            .mmr_snapshot
            .read()
            .map_err(|_| "mmr snapshot lock poisoned".to_string())?;
        Ok((guard.leaf_count(), guard.root_hex()?))
    }

    fn latest_mmr_state(&self) -> Result<Option<(u64, [u8; 32])>, String> {
        let guard = self
            .mmr_snapshot
            .read()
            .map_err(|_| "mmr snapshot lock poisoned".to_string())?;
        guard.latest_mmr_state()
    }

    async fn prove_receipt_in_snapshot(
        &self,
        seq: u64,
    ) -> Result<(u64, [u8; 32], arkhe_verify_core::rbb::mmr::Proof), String> {
        let mut rx = self.mmr_leaf_count_rx.clone();
        if *rx.borrow() <= seq {
            rx.wait_for(|&count| count > seq)
                .await
                .map_err(|_| "mmr snapshot channel closed before leaf publication".to_string())?;
        }
        let guard = self
            .mmr_snapshot
            .read()
            .map_err(|_| "mmr snapshot lock poisoned".to_string())?;
        guard.prove(seq)
    }

    async fn read_stats(&self) -> Result<SolanaSwapStoreStats, String> {
        let (leaf_count, root_hex) = self.mmr_summary()?;
        self.readers
            .read(move |r| r.stats_with_mmr(leaf_count, root_hex))
            .await
    }

    async fn read_health_and_stats(&self) -> Result<SolanaSwapStoreStats, String> {
        let (leaf_count, root_hex) = self.mmr_summary()?;
        self.readers
            .read(move |r| {
                r.health()?;
                r.stats_with_mmr(leaf_count, root_hex)
            })
            .await
    }

    async fn read_receipts_consistent(
        &self,
        limit: u64,
        offset: u64,
    ) -> Result<(Vec<ReceiptSummaryRow>, SolanaSwapStoreStats), String> {
        let (leaf_count, root_hex) = self.mmr_summary()?;
        self.readers
            .read(move |r| {
                let rows = r.list_receipts_up_to(limit, offset, leaf_count)?;
                let stats = r.stats_with_mmr(leaf_count, root_hex)?;
                Ok((rows, stats))
            })
            .await
    }

    async fn read_receipt_row(
        &self,
        receipt_id: String,
    ) -> Result<Option<StoredReceiptRow>, String> {
        self.readers
            .read(move |r| r.get_receipt_row(&receipt_id))
            .await
    }

    async fn read_signing_boundary_events(
        &self,
        auth_id: Option<String>,
    ) -> Result<Vec<SigningBoundaryEventRow>, String> {
        self.readers
            .read(move |r| r.list_signing_boundary_events(auth_id.as_deref()))
            .await
    }

    async fn read_onchain_confirmation(
        &self,
        receipt_id: String,
    ) -> Result<Option<StoredConfirmationRow>, String> {
        self.readers
            .read(move |r| r.get_onchain_confirmation(&receipt_id))
            .await
    }

    async fn read_pending_reconciliations(
        &self,
        limit: u64,
    ) -> Result<Vec<PendingReconciliationRow>, String> {
        self.readers
            .read(move |r| r.list_pending_reconciliations(limit))
            .await
    }

    async fn upsert_idempotent_settlement(
        &self,
        idempotency_key: String,
        receipt_id: String,
        tx_signature: String,
        phase: SwapSettlementPhase,
        now_unix_seconds: i64,
        last_error: Option<String>,
    ) -> Result<IdempotentSettlementOutcome, WriterDispatchError> {
        self.writer
            .call(|reply| SolanaSwapWriterCmd::UpsertIdempotentSettlement {
                idempotency_key,
                receipt_id,
                tx_signature,
                phase,
                now_unix_seconds,
                last_error,
                reply,
            })
            .await
    }

    pub fn with_zerox_client(mut self, client: ZeroXSwapClient) -> Self {
        self.zerox_client = Some(client);
        self
    }

    pub fn with_solana_rpc(mut self, rpc: SolanaRpcReadOnlyClient) -> Self {
        self.solana_rpc = Some(rpc);
        self
    }

    pub fn with_signing_sink(mut self, sink: Arc<dyn IsolatedSigningSink>) -> Self {
        self.signing_sink = sink;
        self
    }

    pub fn public_keys_document(&self) -> PublicKeysDocument {
        PublicKeysDocument {
            schema: "arkhe-solana-swap-public-keys/v1".to_string(),
            authority: RUST_SWAP_AUTHORITY.to_string(),
            network: self.policy.network.clone(),
            policy_digest: self.policy_digest_hex(),
            auth_key_id: self.auth_key_id.clone(),
            auth_public_key_hex: hex::encode(self.auth_signer.verifying_key().to_bytes()),
            receipt_key_id: self.receipt_key_id.clone(),
            receipt_public_key_hex: hex::encode(self.receipt_signer.verifying_key().to_bytes()),
            checkpoint_key_id: self.checkpoint_key_id.clone(),
            checkpoint_public_key_hex: hex::encode(
                self.checkpoint_signer.verifying_key().to_bytes(),
            ),
            trusted_0x_key_ids: self.trusted_0x_keys.keys().cloned().collect(),
        }
    }

    pub fn policy_digest_hex(&self) -> String {
        let raw = serde_json::to_vec(&self.policy).unwrap_or_default();
        let mut buf = Vec::with_capacity(21 + raw.len());
        buf.extend_from_slice(b"ARKHE:SWAP-POLICY:v1\0");
        buf.extend_from_slice(&raw);
        hex::encode(blake3_256(&buf))
    }

    fn sign_checkpoint(
        &self,
        leaf_count: u64,
        root: &[u8; 32],
        issued_at: i64,
    ) -> SignedSwapMmrCheckpoint {
        let payload = SwapMmrCheckpointPayload {
            schema: SWAP_CHECKPOINT_SCHEMA.to_string(),
            profile: "arkhe-rbb-mmr-v3-blake3".to_string(),
            network: self.policy.network.clone(),
            leaf_count,
            root_hex: hex::encode(root),
            issued_at,
            kid: self.checkpoint_key_id.clone(),
        };
        let bytes = serde_json::to_vec(&payload).expect("checkpoint payload serializes");
        let mut preimage = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + bytes.len());
        preimage.extend_from_slice(CHECKPOINT_DOMAIN);
        preimage.extend_from_slice(&bytes);
        let sig = self.checkpoint_signer.sign(&preimage);
        SignedSwapMmrCheckpoint {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn sign_authorization(
        &self,
        payload: SwapTestAuthorizationPayload,
    ) -> SignedSwapTestAuthorization {
        let bytes = serde_json::to_vec(&payload).expect("auth payload serializes");
        let mut preimage = Vec::with_capacity(AUTH_DOMAIN.len() + bytes.len());
        preimage.extend_from_slice(AUTH_DOMAIN);
        preimage.extend_from_slice(&bytes);
        let sig = self.auth_signer.sign(&preimage);
        SignedSwapTestAuthorization {
            payload,
            signature_hex: hex::encode(sig.to_bytes()),
        }
    }

    fn sign_receipt(
        &self,
        receipt: &SolanaSwapDecisionReceipt,
    ) -> Result<(Vec<u8>, String), String> {
        let leaf_json = serde_json::to_vec(receipt).map_err(|e| e.to_string())?;
        let mut preimage = Vec::with_capacity(RECEIPT_DOMAIN.len() + leaf_json.len());
        preimage.extend_from_slice(RECEIPT_DOMAIN);
        preimage.extend_from_slice(&leaf_json);
        let sig = self.receipt_signer.sign(&preimage);
        Ok((leaf_json, hex::encode(sig.to_bytes())))
    }

    fn sign_confirmation_receipt(
        &self,
        receipt: &SolanaSwapConfirmationReceipt,
    ) -> Result<(Vec<u8>, String), String> {
        let raw_json = serde_json::to_vec(receipt).map_err(|e| e.to_string())?;
        let mut preimage = Vec::with_capacity(CONFIRMATION_DOMAIN.len() + raw_json.len());
        preimage.extend_from_slice(CONFIRMATION_DOMAIN);
        preimage.extend_from_slice(&raw_json);
        let sig = self.receipt_signer.sign(&preimage);
        Ok((raw_json, hex::encode(sig.to_bytes())))
    }
}

fn verify_ed25519_hex(domain: &[u8], payload: &[u8], sig_hex: &str, vk: &VerifyingKey) -> bool {
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let mut preimage = Vec::with_capacity(domain.len() + payload.len());
    preimage.extend_from_slice(domain);
    preimage.extend_from_slice(payload);
    vk.verify_strict(&preimage, &sig).is_ok()
}

pub fn verify_signed_authorization(
    auth: &SignedSwapTestAuthorization,
    auth_vk: &VerifyingKey,
    now_unix_seconds: i64,
) -> Result<(), (&'static str, String)> {
    if auth.payload.schema != SWAP_AUTH_SCHEMA
        || auth.payload.verdict != VERDICT_ELIGIBLE
        || auth.payload.authority != RUST_SWAP_AUTHORITY
    {
        return Err((
            "NON_ELIGIBLE_AUTHORIZATION",
            "Authorization schema, verdict, or authority is invalid.".to_string(),
        ));
    }
    let payload_bytes = serde_json::to_vec(&auth.payload).map_err(|e| {
        (
            "MALFORMED_AUTHORIZATION",
            format!("serialization failed: {e}"),
        )
    })?;
    if !verify_ed25519_hex(AUTH_DOMAIN, &payload_bytes, &auth.signature_hex, auth_vk) {
        return Err((
            "INVALID_AUTHORIZATION_SIGNATURE",
            "Authorization Ed25519 signature verification failed.".to_string(),
        ));
    }
    if now_unix_seconds < auth.payload.issued_at || now_unix_seconds > auth.payload.expires_at {
        return Err((
            "AUTHORIZATION_EXPIRED_OR_NOT_YET_VALID",
            "Authorization timestamp is outside its validity window.".to_string(),
        ));
    }
    Ok(())
}

/// Offline verification of an exported [`SolanaSwapOfflineBundle`] against pinned verifying keys.
/// Zero database or network access required.
pub fn verify_solana_swap_receipt_bundle(
    bundle: &SolanaSwapOfflineBundle,
    auth_vk: &VerifyingKey,
    receipt_vk: &VerifyingKey,
    checkpoint_vk: &VerifyingKey,
) -> Result<(), String> {
    if bundle.schema != "arkhe-solana-swap-offline-bundle/v1" {
        return Err("unsupported offline bundle schema".to_string());
    }

    // 1. Verify checkpoint Ed25519 signature
    let cp_bytes = serde_json::to_vec(&bundle.checkpoint.payload).map_err(|e| e.to_string())?;
    if !verify_ed25519_hex(
        CHECKPOINT_DOMAIN,
        &cp_bytes,
        &bundle.checkpoint.signature_hex,
        checkpoint_vk,
    ) {
        return Err("checkpoint Ed25519 signature invalid".to_string());
    }

    // 2. Decode raw leaf JSON and verify receipt Ed25519 signature
    let leaf_json = base64_decode_strict(&bundle.leaf_json_base64)?;
    if !verify_ed25519_hex(
        RECEIPT_DOMAIN,
        &leaf_json,
        &bundle.receipt_signature_hex,
        receipt_vk,
    ) {
        return Err("receipt Ed25519 signature invalid".to_string());
    }

    // 3. Verify parsed receipt matches signed leaf_json exactly
    let decoded_receipt: SolanaSwapDecisionReceipt =
        serde_json::from_slice(&leaf_json).map_err(|e| format!("leaf_json parse failed: {e}"))?;
    let provided_receipt_val = serde_json::to_value(&bundle.receipt).map_err(|e| e.to_string())?;
    let decoded_receipt_val = serde_json::to_value(&decoded_receipt).map_err(|e| e.to_string())?;
    if provided_receipt_val != decoded_receipt_val {
        return Err("bundle.receipt diverges from signed leaf_json_base64".to_string());
    }

    // 4. Verify rbb::mmr v3 inclusion proof against signed checkpoint root
    let leaf_digest = blake3_256(&leaf_json);
    let root_bytes = hex::decode(&bundle.checkpoint.payload.root_hex)
        .map_err(|_| "invalid checkpoint root_hex".to_string())?;
    let expected_root: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| "checkpoint root must be 32 bytes".to_string())?;
    mmr::verify(
        &leaf_digest,
        &bundle.mmr_proof,
        bundle.checkpoint.payload.leaf_count,
        &expected_root,
    )
    .map_err(|e| format!("rbb::mmr inclusion verification failed: {e:?}"))?;

    // 5. Verify zero real signatures / zero broadcasts and authorization eligibility invariants
    if decoded_receipt.real_signatures_produced != 0 || decoded_receipt.broadcast_calls != 0 {
        return Err(
            "pilot invariant violated: real_signatures_produced or broadcast_calls non-zero"
                .to_string(),
        );
    }
    if decoded_receipt.policy_verdict == VERDICT_ELIGIBLE {
        let Some(auth) = &decoded_receipt.authorization else {
            return Err("ELEGÍVEL receipt missing authorization".to_string());
        };
        verify_signed_authorization(auth, auth_vk, decoded_receipt.clock_unix_seconds)
            .map_err(|(c, d)| format!("authorization check failed: {c}: {d}"))?;
        let Some(eval) = &decoded_receipt.evaluation else {
            return Err("ELEGÍVEL receipt missing evaluation".to_string());
        };
        if auth.payload.compiled_message_sha256 != eval.compiled_message.sha256
            || auth.payload.compiled_message_blake3 != eval.compiled_message.blake3
        {
            return Err("authorization message digest does not match evaluation".to_string());
        }
    } else if decoded_receipt.authorization.is_some() {
        return Err(format!(
            "non-eligible receipt ({}) illegally contains authorization",
            decoded_receipt.policy_verdict
        ));
    }

    Ok(())
}

/// Offline verification of Evidence #3 (post-execution on-chain confirmation receipt).
pub fn verify_solana_swap_confirmation_receipt(
    signed: &SignedConfirmationReceipt,
    receipt_vk: &VerifyingKey,
) -> Result<(), String> {
    let raw_bytes = base64_decode_strict(&signed.receipt_json_base64)
        .map_err(|e| format!("invalid confirmation receiptJsonBase64: {e}"))?;
    let sig_bytes = hex::decode(&signed.signature_hex)
        .map_err(|e| format!("invalid confirmation signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "confirmation signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let mut msg = Vec::with_capacity(CONFIRMATION_DOMAIN.len() + raw_bytes.len());
    msg.extend_from_slice(CONFIRMATION_DOMAIN);
    msg.extend_from_slice(&raw_bytes);
    receipt_vk
        .verify_strict(&msg, &sig)
        .map_err(|_| "confirmation receipt Ed25519 signature invalid".to_string())?;

    let decoded: SolanaSwapConfirmationReceipt = serde_json::from_slice(&raw_bytes)
        .map_err(|e| format!("invalid confirmation receipt JSON: {e}"))?;
    if decoded.schema != SWAP_CONFIRMATION_SCHEMA {
        return Err(format!(
            "unexpected confirmation schema: {}",
            decoded.schema
        ));
    }
    let decoded_val = serde_json::to_value(&decoded).map_err(|e| e.to_string())?;
    let provided_val = serde_json::to_value(&signed.receipt).map_err(|e| e.to_string())?;
    if decoded_val != provided_val {
        return Err("confirmation receipt object does not match signed bytes".to_string());
    }
    Ok(())
}

fn swap_err(status: StatusCode, locale: Locale, code: &'static str, key: &str) -> HttpApiError {
    HttpApiError::new(status, locale, code, key)
}

fn extract_idempotency_key(
    headers: &HeaderMap,
    body_key: Option<&str>,
    locale: Locale,
) -> Result<Option<String>, HttpApiError> {
    let header_key = match headers.get("idempotency-key") {
        Some(raw) => {
            let s = raw
                .to_str()
                .map_err(|_| {
                    swap_err(
                        StatusCode::BAD_REQUEST,
                        locale,
                        "SWAP_INVALID_IDEMPOTENCY_KEY",
                        "http.error.SWAP_INVALID_TX_SIGNATURE",
                    )
                })?
                .trim();
            if s.is_empty() || s.len() > 128 {
                return Err(swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_IDEMPOTENCY_KEY",
                    "http.error.SWAP_INVALID_TX_SIGNATURE",
                ));
            }
            Some(s.to_string())
        }
        None => None,
    };

    let body_key = match body_key {
        Some(raw) => {
            let s = raw.trim();
            if s.is_empty() || s.len() > 128 {
                return Err(swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_IDEMPOTENCY_KEY",
                    "http.error.SWAP_INVALID_TX_SIGNATURE",
                ));
            }
            Some(s.to_string())
        }
        None => None,
    };

    match (header_key, body_key) {
        (Some(h), Some(b)) if h != b => Err(swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_IDEMPOTENCY_KEY_MISMATCH",
            "http.error.SWAP_INVALID_TX_SIGNATURE",
        )),
        (Some(h), _) => Ok(Some(h)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

fn reconciliation_required_response(
    row: &PendingReconciliationRow,
    duplicate_dispatch_blocked: bool,
) -> (StatusCode, Json<Value>) {
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "status": "RECONCILIATION_REQUIRED",
            "settlementPhase": row.phase.as_str(),
            "idempotencyKey": row.idempotency_key,
            "receiptId": row.receipt_id,
            "txSignature": row.tx_signature,
            "attempts": row.attempts,
            "lastError": row.last_error,
            "authorization": Value::Null,
            "duplicateDispatchBlocked": duplicate_dispatch_blocked,
        })),
    )
}

fn is_tx_size_exceeded_error(err: &str) -> bool {
    err.contains(TX_PACKET_SIZE_EXCEEDED) || err.contains("exceeds 1232-byte limit")
}

fn authenticate(
    headers: &HeaderMap,
    state: &SolanaSwapGatewayState,
    locale: Locale,
) -> Result<(), HttpApiError> {
    if !crate::http_auth::verify_bearer_token(headers, &state.token) {
        return Err(swap_err(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

async fn health(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let stats = state.read_health_and_stats().await.map_err(|_| {
        swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_STORE_UNAVAILABLE",
            "http.error.SWAP_STORE_UNAVAILABLE",
        )
    })?;
    Ok(Json(json!({
        "status": "ok",
        "authority": RUST_SWAP_AUTHORITY,
        "network": state.policy.network,
        "policyDigest": state.policy_digest_hex(),
        "receiptCount": stats.receipt_count,
        "consumed0xResponses": stats.consumed_0x_count,
        "issuedAuthorizations": stats.issued_auth_count,
        "consumedAuthorizations": stats.consumed_auth_count,
        "signingBoundaryEvents": stats.signing_boundary_event_count,
        "onchainConfirmations": stats.onchain_confirmation_count,
        "pendingReconciliations": stats.pending_reconciliation_count,
        "mmrRootHex": stats.mmr_root_hex,
        "signingSink": state.signing_sink.name(),
        "testSignerCalls": state.test_signer_calls.load(Ordering::SeqCst),
        "realSignaturesProduced": state.real_signatures_produced.load(Ordering::SeqCst),
        "broadcastCalls": state.broadcast_calls.load(Ordering::SeqCst),
        "upstream": {
            "zeroxConfigured": state.zerox_client.is_some(),
            "solanaRpcConfigured": state.solana_rpc.is_some(),
            "solanaRpcEndpointCount": state
                .solana_rpc
                .as_ref()
                .map(|r| r.rpc_endpoint_count())
                .unwrap_or(0),
            "altQuorumMin": state
                .solana_rpc
                .as_ref()
                .map(|r| r.min_alt_quorum())
                .unwrap_or(0),
            "altObserverConfigured": state
                .solana_rpc
                .as_ref()
                .map(|r| r.has_alt_observer())
                .unwrap_or(false),
        },
    })))
}

async fn evaluate_swap(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<EvaluateSwapRequest>,
) -> Result<(StatusCode, Json<EvaluateSwapResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    evaluate_swap_internal(&state, req, locale).await
}

async fn evaluate_swap_internal(
    state: &Arc<SolanaSwapGatewayState>,
    req: EvaluateSwapRequest,
    locale: Locale,
) -> Result<(StatusCode, Json<EvaluateSwapResponse>), HttpApiError> {
    if req.provenance != "0x-official" && req.provenance != "test-fixture" {
        return Err(swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_PROVENANCE",
            "http.error.SWAP_INVALID_PROVENANCE",
        ));
    }

    let now = (state.clock)();
    let policy_digest = state.policy_digest_hex();
    let receipt_id = format!("rcpt-{}", uuid::Uuid::new_v4());

    // Invariant 1: RFC 9421 Ed25519 verification against server-pinned keys & clock
    // Offloaded to blocking pool so cryptographic verification never blocks Tokio workers or writer actor.
    let mut http_check = {
        let req_ev = req.request.clone();
        let res_ev = req.response.clone();
        let trusted_keys = state.trusted_0x_keys.clone();
        let max_age = state.max_0x_age_seconds;
        tokio::task::spawn_blocking(move || {
            verify_0x_http_response(
                &req_ev,
                &res_ev,
                &trusted_keys,
                now,
                max_age,
                DEFAULT_MAX_FUTURE_SKEW_SECONDS,
                DEFAULT_0X_TAG,
            )
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?
    };

    // Durable single-use replay guard: ONLY written AFTER RFC 9421 cryptographic auth passes!
    if http_check.ok {
        let sig_digest = http_check
            .response_signature_digest
            .clone()
            .unwrap_or_default();
        let key_id = http_check.key_id.clone().unwrap_or_default();
        let created = http_check.created.unwrap_or(now);
        let first_use = state
            .writer
            .call(|reply| SolanaSwapWriterCmd::Consume0xResponseOnce {
                response_sig_digest: sig_digest,
                key_id,
                created_at: created,
                consumed_at: now,
                reply,
            })
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "SWAP_REPLAY_STORE_ERROR",
                    "http.error.SWAP_REPLAY_STORE_ERROR",
                )
            })?;
        if !first_use {
            http_check.ok = false;
            http_check.code = "RESPONSE_REPLAY_DETECTED".to_string();
            http_check.detail = "Authentic 0x response was already consumed in durable SQLite WAL store; single-use enforced even within 60s window.".to_string();
        }
    }

    let (policy_verdict, reason_code, reason_detail, evaluation, authorization, http_status) =
        if !http_check.ok {
            (
                VERDICT_BLOCKED.to_string(),
                http_check.code.clone(),
                http_check.detail.clone(),
                None,
                None,
                StatusCode::FORBIDDEN,
            )
        } else {
            // Invariant 2: Decode (or natively compile in Rust) Solana MessageV0 wire bytes & evaluate
            // Offloaded to blocking pool so CPU-bound MessageV0 compilation/evaluation stays off writer actor.
            let body_b64 = req.response.body_base64.clone();
            let compiled_b64 = req.compiled_message_base64.clone();
            let recent_bh = req.recent_blockhash.clone();
            let policy_clone = state.policy.clone();
            let alts = req.address_lookup_tables;

            let eval = tokio::task::spawn_blocking(move || -> Result<_, HttpApiError> {
                let raw_res_bytes = base64_decode_strict(&body_b64).map_err(|_| {
                    swap_err(
                        StatusCode::BAD_REQUEST,
                        locale,
                        "SWAP_INVALID_BODY_BASE64",
                        "http.error.SWAP_INVALID_BODY_BASE64",
                    )
                })?;
                let raw_res_json: Value = serde_json::from_slice(&raw_res_bytes).map_err(|_| {
                    swap_err(
                        StatusCode::BAD_REQUEST,
                        locale,
                        "SWAP_INVALID_0X_JSON",
                        "http.error.SWAP_INVALID_0X_JSON",
                    )
                })?;
                let normalized_payload = normalize_raw_0x_payload(&raw_res_json).map_err(|_| {
                    swap_err(
                        StatusCode::BAD_REQUEST,
                        locale,
                        "SWAP_INVALID_0X_PAYLOAD",
                        "http.error.SWAP_INVALID_0X_PAYLOAD",
                    )
                })?;
                let compiled_bytes = match (&compiled_b64, &recent_bh) {
                    (Some(b64), _) => base64_decode_strict(b64).map_err(|_| {
                        swap_err(
                            StatusCode::BAD_REQUEST,
                            locale,
                            "SWAP_INVALID_COMPILED_MESSAGE_BASE64",
                            "http.error.SWAP_INVALID_COMPILED_MESSAGE_BASE64",
                        )
                    })?,
                    (None, Some(bh)) => {
                        compile_solana_message_v0(
                            &policy_clone.taker,
                            bh,
                            &normalized_payload,
                            &alts,
                        )
                        .map_err(|err| {
                            if is_tx_size_exceeded_error(&err) {
                                swap_err(
                                    StatusCode::BAD_REQUEST,
                                    locale,
                                    SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT,
                                    "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
                                )
                                .with_field("detail", Value::String(err))
                            } else {
                                swap_err(
                                    StatusCode::BAD_REQUEST,
                                    locale,
                                    "SWAP_MESSAGE_V0_COMPILE_FAILED",
                                    "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
                                )
                            }
                        })?
                        .compiled_message_bytes
                    }
                    (None, None) => {
                        return Err(swap_err(
                            StatusCode::BAD_REQUEST,
                            locale,
                            "SWAP_MISSING_MESSAGE_OR_BLOCKHASH",
                            "http.error.SWAP_MISSING_MESSAGE_OR_BLOCKHASH",
                        ));
                    }
                };

                let ctx = EvaluationContext {
                    policy: policy_clone,
                    address_lookup_tables: alts,
                    swap_instructions_payload: normalized_payload,
                };

                evaluate_message_v0(&compiled_bytes, &ctx).map_err(|err| {
                    if is_tx_size_exceeded_error(&err) {
                        swap_err(
                            StatusCode::BAD_REQUEST,
                            locale,
                            SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT,
                            "http.error.SWAP_MESSAGE_V0_EVAL_FAILED",
                        )
                        .with_field("detail", Value::String(err))
                    } else {
                        swap_err(
                            StatusCode::BAD_REQUEST,
                            locale,
                            "SWAP_MESSAGE_V0_EVAL_FAILED",
                            "http.error.SWAP_MESSAGE_V0_EVAL_FAILED",
                        )
                    }
                })
            })
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    locale,
                    "SWAP_MESSAGE_V0_EVAL_FAILED",
                    "http.error.SWAP_MESSAGE_V0_EVAL_FAILED",
                )
            })??;

            if eval.verdict == VERDICT_ELIGIBLE {
                let auth_id = format!("auth-{}", uuid::Uuid::new_v4());
                let expires_at = now + state.auth_ttl_seconds;
                let msg_sha256 = eval.compiled_message.sha256.clone();
                let msg_blake3 = eval.compiled_message.blake3.clone();
                let auth_id_for_store = auth_id.clone();
                state
                    .writer
                    .call(|reply| SolanaSwapWriterCmd::RecordIssuedAuthorization {
                        auth_id: auth_id_for_store,
                        message_sha256: msg_sha256,
                        message_blake3: msg_blake3,
                        expires_at,
                        reply,
                    })
                    .await
                    .map_err(|_| {
                        swap_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "SWAP_AUTHORIZATION_PERSIST_FAILED",
                            "http.error.SWAP_AUTHORIZATION_PERSIST_FAILED",
                        )
                    })?;

                let auth_payload = SwapTestAuthorizationPayload {
                    schema: SWAP_AUTH_SCHEMA.to_string(),
                    mode: "OFFLINE_TEST_AUTHORIZATION_ONLY".to_string(),
                    authority: RUST_SWAP_AUTHORITY.to_string(),
                    auth_id,
                    network: state.policy.network.clone(),
                    verdict: VERDICT_ELIGIBLE.to_string(),
                    policy_digest: policy_digest.clone(),
                    request_body_sha256: http_check.request_body_sha256.clone(),
                    response_body_sha256: http_check.response_body_sha256.clone(),
                    compiled_message_sha256: eval.compiled_message.sha256.clone(),
                    compiled_message_blake3: eval.compiled_message.blake3.clone(),
                    issued_at: now,
                    expires_at,
                    kid: state.auth_key_id.clone(),
                };
                let state_for_auth_sign = state.clone();
                let auth = tokio::task::spawn_blocking(move || {
                    state_for_auth_sign.sign_authorization(auth_payload)
                })
                .await
                .map_err(|_| {
                    swap_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        locale,
                        "SWAP_RECEIPT_SIGN_FAILED",
                        "http.error.SWAP_RECEIPT_SIGN_FAILED",
                    )
                })?;

                let rc = eval.reason_code.clone();
                let rd = eval.reason_detail.clone();
                (
                    VERDICT_ELIGIBLE.to_string(),
                    rc,
                    rd,
                    Some(eval),
                    Some(auth),
                    StatusCode::OK,
                )
            } else {
                let status = if eval.verdict == VERDICT_INCONCLUSIVE {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::FORBIDDEN
                };
                let v = eval.verdict.clone();
                let rc = eval.reason_code.clone();
                let rd = eval.reason_detail.clone();
                (v, rc, rd, Some(eval), None, status)
            }
        };

    let receipt = SolanaSwapDecisionReceipt {
        schema: SWAP_RECEIPT_SCHEMA.to_string(),
        receipt_id: receipt_id.clone(),
        case_id: req.case_id,
        provenance: req.provenance.clone(),
        decision_authority: RUST_SWAP_AUTHORITY.to_string(),
        clock_unix_seconds: now,
        policy_digest,
        policy_verdict: policy_verdict.clone(),
        signing_boundary_outcome: "NOT_INVOKED".to_string(),
        final_outcome: policy_verdict.clone(),
        reason_code: reason_code.clone(),
        reason_detail: reason_detail.clone(),
        http_verification: http_check.clone(),
        evaluation,
        authorization: authorization.clone(),
        receipt_kid: state.receipt_key_id.clone(),
        real_signatures_produced: state.real_signatures_produced.load(Ordering::SeqCst),
        broadcast_calls: state.broadcast_calls.load(Ordering::SeqCst),
    };

    let (leaf_json, receipt_sig_hex) = {
        let state_for_sign = state.clone();
        let receipt_clone = receipt.clone();
        tokio::task::spawn_blocking(move || state_for_sign.sign_receipt(&receipt_clone))
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    locale,
                    "SWAP_RECEIPT_SIGN_FAILED",
                    "http.error.SWAP_RECEIPT_SIGN_FAILED",
                )
            })?
            .map_err(|_| {
                swap_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    locale,
                    "SWAP_RECEIPT_SIGN_FAILED",
                    "http.error.SWAP_RECEIPT_SIGN_FAILED",
                )
            })?
    };

    let appended = state
        .writer
        .call(|reply| SolanaSwapWriterCmd::AppendReceipt {
            receipt_id: receipt_id.clone(),
            leaf_json,
            signature_hex: receipt_sig_hex.clone(),
            verdict: policy_verdict.clone(),
            final_outcome: receipt.final_outcome.clone(),
            reply,
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_RECEIPT_COMMIT_FAILED",
                "http.error.SWAP_RECEIPT_COMMIT_FAILED",
            )
        })?;

    let checkpoint = {
        let state_for_cp = state.clone();
        let leaf_count = appended.leaf_count;
        let root = appended.mmr_root;
        tokio::task::spawn_blocking(move || state_for_cp.sign_checkpoint(leaf_count, &root, now))
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    locale,
                    "SWAP_RECEIPT_SIGN_FAILED",
                    "http.error.SWAP_RECEIPT_SIGN_FAILED",
                )
            })?
    };

    Ok((
        http_status,
        Json(EvaluateSwapResponse {
            receipt_id,
            provenance: req.provenance,
            decision_authority: RUST_SWAP_AUTHORITY.to_string(),
            policy_verdict: policy_verdict.clone(),
            final_outcome: policy_verdict,
            reason_code,
            reason_detail,
            http_signature_valid: http_check.ok,
            authorization,
            receipt,
            receipt_signature_hex: receipt_sig_hex,
            mmr_proof: appended.mmr_proof,
            checkpoint,
            test_signer_calls: state.test_signer_calls.load(Ordering::SeqCst),
            real_signatures_produced: state.real_signatures_produced.load(Ordering::SeqCst),
            broadcast_calls: state.broadcast_calls.load(Ordering::SeqCst),
        }),
    ))
}

#[allow(clippy::too_many_arguments)]
async fn reject_boundary_and_log(
    state: &SolanaSwapGatewayState,
    auth_id: &str,
    code: &str,
    detail: String,
    received_sha256: &str,
    received_blake3: &str,
    authorized_sha256: &str,
    now: i64,
    locale: Locale,
) -> Result<(StatusCode, Json<SigningBoundaryResponse>), HttpApiError> {
    state
        .writer
        .call(|reply| SolanaSwapWriterCmd::RecordSigningBoundaryEvent {
            auth_id: auth_id.to_string(),
            accepted: false,
            reject_code: Some(code.to_string()),
            received_sha256: received_sha256.to_string(),
            received_blake3: received_blake3.to_string(),
            recorded_at: now,
            reply,
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_BOUNDARY_AUDIT_LOG_FAILED",
                "http.error.SWAP_BOUNDARY_AUDIT_LOG_FAILED",
            )
        })?;
    Ok((
        StatusCode::FORBIDDEN,
        Json(SigningBoundaryResponse {
            accepted: false,
            signing_boundary_outcome: "REJECTED_AT_BOUNDARY".to_string(),
            reject_code: Some(code.to_string()),
            reject_detail: Some(detail),
            received_message_sha256: received_sha256.to_string(),
            received_message_blake3: received_blake3.to_string(),
            authorized_message_sha256: authorized_sha256.to_string(),
            exact_message_match: false,
            test_signer_calls: state.test_signer_calls.load(Ordering::SeqCst),
            real_signatures_produced: state.real_signatures_produced.load(Ordering::SeqCst),
            broadcast_calls: state.broadcast_calls.load(Ordering::SeqCst),
        }),
    ))
}

async fn signing_boundary(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<SigningBoundaryRequest>,
) -> Result<(StatusCode, Json<SigningBoundaryResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;

    let msg_bytes = base64_decode_strict(&req.compiled_message_base64).map_err(|_| {
        swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_COMPILED_MESSAGE_BASE64",
            "http.error.SWAP_INVALID_COMPILED_MESSAGE_BASE64",
        )
    })?;
    let received_sha256 = sha256_hex(&msg_bytes);
    let received_blake3 = hex::encode(blake3_256(&msg_bytes));
    let authorized_sha256 = req.authorization.payload.compiled_message_sha256.clone();
    let auth_id = req.authorization.payload.auth_id.clone();
    let now = (state.clock)();

    // 1. Verify Ed25519 signature & validity window on authorization envelope (off writer actor)
    let auth_vk = state.auth_signer.verifying_key();
    if let Err((code, detail)) = verify_signed_authorization(&req.authorization, &auth_vk, now) {
        return reject_boundary_and_log(
            &state,
            &auth_id,
            code,
            detail,
            &received_sha256,
            &received_blake3,
            &authorized_sha256,
            now,
            locale,
        )
        .await;
    }

    // 2. Verify exact message digest binding BEFORE consuming authorization or touching key sink
    if received_sha256 != req.authorization.payload.compiled_message_sha256
        || received_blake3 != req.authorization.payload.compiled_message_blake3
    {
        return reject_boundary_and_log(
            &state,
            &auth_id,
            "MESSAGE_DIGEST_MISMATCH_AFTER_AUTHORIZATION",
            format!(
                "Delivered message digest ({received_sha256}) differs from authorized digest ({}). Key was not called.",
                req.authorization.payload.compiled_message_sha256
            ),
            &received_sha256,
            &received_blake3,
            &authorized_sha256,
            now,
            locale,
        )
        .await;
    }

    // 3. Atomically consume single-use authorization in SQLite WAL via writer actor
    let consume = state
        .writer
        .call(|reply| SolanaSwapWriterCmd::ConsumeAuthorizationOnce {
            auth_id: auth_id.clone(),
            received_sha256: received_sha256.clone(),
            received_blake3: received_blake3.clone(),
            now,
            reply,
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_AUTHORIZATION_STORE_ERROR",
                "http.error.SWAP_AUTHORIZATION_STORE_ERROR",
            )
        })?;

    match consume {
        AuthConsumeStatus::NotFound => {
            return reject_boundary_and_log(
                &state,
                &auth_id,
                "AUTHORIZATION_NOT_ISSUED_BY_GATEWAY",
                "Authorization id was not issued by this gateway.".to_string(),
                &received_sha256,
                &received_blake3,
                &authorized_sha256,
                now,
                locale,
            )
            .await;
        }
        AuthConsumeStatus::AlreadyConsumed => {
            return reject_boundary_and_log(
                &state,
                &auth_id,
                "AUTHORIZATION_ALREADY_CONSUMED",
                "Single-use authorization was already consumed.".to_string(),
                &received_sha256,
                &received_blake3,
                &authorized_sha256,
                now,
                locale,
            )
            .await;
        }
        AuthConsumeStatus::Expired => {
            return reject_boundary_and_log(
                &state,
                &auth_id,
                "AUTHORIZATION_EXPIRED",
                "Authorization expired before signing boundary submission.".to_string(),
                &received_sha256,
                &received_blake3,
                &authorized_sha256,
                now,
                locale,
            )
            .await;
        }
        AuthConsumeStatus::DigestMismatch { .. } => {
            return reject_boundary_and_log(
                &state,
                &auth_id,
                "MESSAGE_DIGEST_MISMATCH_AFTER_AUTHORIZATION",
                "Delivered message digest does not match durable authorization record.".to_string(),
                &received_sha256,
                &received_blake3,
                &authorized_sha256,
                now,
                locale,
            )
            .await;
        }
        AuthConsumeStatus::Consumed => {}
    }

    state
        .writer
        .call(|reply| SolanaSwapWriterCmd::RecordSigningBoundaryEvent {
            auth_id: auth_id.clone(),
            accepted: true,
            reject_code: None,
            received_sha256: received_sha256.clone(),
            received_blake3: received_blake3.clone(),
            recorded_at: now,
            reply,
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_BOUNDARY_AUDIT_LOG_FAILED",
                "http.error.SWAP_BOUNDARY_AUDIT_LOG_FAILED",
            )
        })?;

    // 4. Isolated signing sink executed off the writer actor thread (spawn_blocking)
    let sink_outcome = {
        let sink = state.signing_sink.clone();
        let auth_id_owned = auth_id.clone();
        let msg_bytes_owned = msg_bytes;
        let sha256_owned = received_sha256.clone();
        let blake3_owned = received_blake3.clone();
        let authorization_owned = req.authorization;
        tokio::task::spawn_blocking(move || {
            sink.accept_authorized_message(&SigningSinkInvocation {
                auth_id: &auth_id_owned,
                compiled_message_bytes: &msg_bytes_owned,
                compiled_message_sha256: &sha256_owned,
                compiled_message_blake3: &blake3_owned,
                authorization: &authorization_owned,
            })
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_SIGNING_SINK_ERROR",
                "http.error.SWAP_SIGNING_SINK_ERROR",
            )
        })?
        .map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_SIGNING_SINK_ERROR",
                "http.error.SWAP_SIGNING_SINK_ERROR",
            )
        })?
    };
    let calls = state.test_signer_calls.fetch_add(1, Ordering::SeqCst) + 1;
    if sink_outcome.real_signature_produced {
        state
            .real_signatures_produced
            .fetch_add(1, Ordering::SeqCst);
    }
    Ok((
        StatusCode::OK,
        Json(SigningBoundaryResponse {
            accepted: true,
            signing_boundary_outcome: sink_outcome.mode_label,
            reject_code: None,
            reject_detail: None,
            received_message_sha256: received_sha256,
            received_message_blake3: received_blake3,
            authorized_message_sha256: authorized_sha256,
            exact_message_match: true,
            test_signer_calls: calls,
            real_signatures_produced: state.real_signatures_produced.load(Ordering::SeqCst),
            broadcast_calls: state.broadcast_calls.load(Ordering::SeqCst),
        }),
    ))
}

async fn get_public_keys(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<PublicKeysDocument>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    Ok(Json(state.public_keys_document()))
}

async fn list_receipts(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Query(q): Query<ListReceiptsQuery>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let limit = q.limit.unwrap_or(50);
    let offset = q.offset.unwrap_or(0);
    let (rows, stats) = state
        .read_receipts_consistent(limit, offset)
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "seq": r.seq,
                "receiptId": r.receipt_id,
                "leafDigest": r.leaf_digest,
                "verdict": r.verdict,
                "finalOutcome": r.final_outcome,
            })
        })
        .collect();
    Ok(Json(json!({
        "total": stats.receipt_count,
        "mmrRootHex": stats.mmr_root_hex,
        "limit": limit.clamp(1, 200),
        "offset": offset,
        "receipts": items,
    })))
}

async fn list_signing_boundary_events(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Query(q): Query<ListBoundaryEventsQuery>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let rows = state
        .read_signing_boundary_events(q.auth_id)
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?;
    let events: Vec<Value> = rows
        .into_iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "authId": e.auth_id,
                "accepted": e.accepted,
                "rejectCode": e.reject_code,
                "receivedSha256": e.received_sha256,
                "receivedBlake3": e.received_blake3,
                "recordedAt": e.recorded_at,
            })
        })
        .collect();
    Ok(Json(json!({
        "count": events.len(),
        "events": events,
    })))
}

async fn verify_bundle_http(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(bundle): Json<SolanaSwapOfflineBundle>,
) -> Result<(StatusCode, Json<VerifyBundleResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let res = verify_solana_swap_receipt_bundle(
        &bundle,
        &state.auth_signer.verifying_key(),
        &state.receipt_signer.verifying_key(),
        &state.checkpoint_signer.verifying_key(),
    );
    match res {
        Ok(()) => Ok((
            StatusCode::OK,
            Json(VerifyBundleResponse {
                valid: true,
                error: None,
                receipt_id: bundle.receipt_id,
                policy_verdict: bundle.receipt.policy_verdict,
                provenance: bundle.receipt.provenance,
            }),
        )),
        Err(err) => Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(VerifyBundleResponse {
                valid: false,
                error: Some(err),
                receipt_id: bundle.receipt_id,
                policy_verdict: bundle.receipt.policy_verdict,
                provenance: bundle.receipt.provenance,
            }),
        )),
    }
}

async fn get_receipt_bundle(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Result<Json<SolanaSwapOfflineBundle>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let Some(stored) = state.read_receipt_row(receipt_id).await.map_err(|_| {
        swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_STORE_UNAVAILABLE",
            "http.error.SWAP_STORE_UNAVAILABLE",
        )
    })?
    else {
        return Err(swap_err(
            StatusCode::NOT_FOUND,
            locale,
            "SWAP_RECEIPT_NOT_FOUND",
            "http.error.SWAP_RECEIPT_NOT_FOUND",
        ));
    };

    let (leaf_count, mmr_root, mmr_proof) = state
        .prove_receipt_in_snapshot(stored.seq)
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?;

    let receipt: SolanaSwapDecisionReceipt =
        serde_json::from_slice(&stored.leaf_json).map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_CORRUPTED_RECEIPT",
                "http.error.SWAP_CORRUPTED_RECEIPT",
            )
        })?;
    let now = (state.clock)();
    let checkpoint = state.sign_checkpoint(leaf_count, &mmr_root, now);

    Ok(Json(SolanaSwapOfflineBundle {
        schema: "arkhe-solana-swap-offline-bundle/v1".to_string(),
        receipt_id: stored.receipt_id,
        leaf_index: stored.seq,
        leaf_json_base64: arkhe_verify_core::rfc9421::base64_encode(&stored.leaf_json),
        receipt,
        receipt_signature_hex: stored.signature_hex,
        mmr_proof,
        checkpoint,
    }))
}

async fn get_policy(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    Ok(Json(json!({
        "authority": RUST_SWAP_AUTHORITY,
        "policyDigest": state.policy_digest_hex(),
        "policy": state.policy,
    })))
}

async fn get_checkpoint(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<SignedSwapMmrCheckpoint>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let Some((leaf_count, root)) = state.latest_mmr_state().map_err(|_| {
        swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_STORE_UNAVAILABLE",
            "http.error.SWAP_STORE_UNAVAILABLE",
        )
    })?
    else {
        return Err(swap_err(
            StatusCode::NOT_FOUND,
            locale,
            "SWAP_NO_RECEIPTS_YET",
            "http.error.SWAP_NO_RECEIPTS_YET",
        ));
    };
    let now = (state.clock)();
    Ok(Json(state.sign_checkpoint(leaf_count, &root, now)))
}

async fn compile_message_http(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<CompileMessageRequest>,
) -> Result<Json<CompiledMessageV0Artifact>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let raw_json: Value = match (&req.response_body_base64, req.swap_instructions_payload) {
        (Some(b64), _) => {
            let bytes = base64_decode_strict(b64).map_err(|_| {
                swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_BODY_BASE64",
                    "http.error.SWAP_INVALID_BODY_BASE64",
                )
            })?;
            serde_json::from_slice(&bytes).map_err(|_| {
                swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_0X_JSON",
                    "http.error.SWAP_INVALID_0X_JSON",
                )
            })?
        }
        (None, Some(v)) => v,
        (None, None) => {
            return Err(swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                "SWAP_MISSING_BODY_OR_INSTRUCTIONS",
                "http.error.SWAP_MISSING_BODY_OR_INSTRUCTIONS",
            ));
        }
    };
    let normalized = normalize_raw_0x_payload(&raw_json).map_err(|_| {
        swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_0X_PAYLOAD",
            "http.error.SWAP_INVALID_0X_PAYLOAD",
        )
    })?;
    let payer = req.payer.as_deref().unwrap_or(&state.policy.taker);
    let artifact = compile_solana_message_v0(
        payer,
        &req.recent_blockhash,
        &normalized,
        &req.address_lookup_tables,
    )
    .map_err(|err| {
        if is_tx_size_exceeded_error(&err) {
            swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT,
                "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
            )
            .with_field("detail", Value::String(err))
        } else {
            swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                "SWAP_MESSAGE_V0_COMPILE_FAILED",
                "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
            )
        }
    })?;
    Ok(Json(artifact))
}

async fn confirm_receipt_onchain(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
    Json(evidence): Json<OnChainConfirmationEvidence>,
) -> Result<(StatusCode, Json<SignedConfirmationReceipt>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    confirm_receipt_internal(&state, receipt_id, evidence, locale).await
}

async fn confirm_receipt_internal(
    state: &SolanaSwapGatewayState,
    receipt_id: String,
    evidence: OnChainConfirmationEvidence,
    locale: Locale,
) -> Result<(StatusCode, Json<SignedConfirmationReceipt>), HttpApiError> {
    let Some(stored) = state
        .read_receipt_row(receipt_id.clone())
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?
    else {
        return Err(swap_err(
            StatusCode::NOT_FOUND,
            locale,
            "SWAP_RECEIPT_NOT_FOUND",
            "http.error.SWAP_RECEIPT_NOT_FOUND",
        ));
    };
    let decision: SolanaSwapDecisionReceipt =
        serde_json::from_slice(&stored.leaf_json).map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_CORRUPTED_RECEIPT",
                "http.error.SWAP_CORRUPTED_RECEIPT",
            )
        })?;
    let Some(auth) = decision.authorization else {
        return Err(HttpApiError::with_args(
            StatusCode::CONFLICT,
            locale,
            "SWAP_RECEIPT_NOT_AUTHORIZED",
            "http.error.SWAP_RECEIPT_NOT_AUTHORIZED",
            &[
                ("receipt_id", &receipt_id),
                ("verdict", &decision.policy_verdict),
            ],
        ));
    };

    let reconciliation = reconcile_solana_confirmation(
        &state.policy,
        &auth.payload.compiled_message_sha256,
        &auth.payload.compiled_message_blake3,
        &evidence,
    )
    .map_err(|_| {
        swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_CONFIRMATION_EVIDENCE",
            "http.error.SWAP_INVALID_CONFIRMATION_EVIDENCE",
        )
    })?;

    let now = (state.clock)();
    let receipt = SolanaSwapConfirmationReceipt {
        schema: SWAP_CONFIRMATION_SCHEMA.to_string(),
        receipt_id: receipt_id.clone(),
        auth_id: auth.payload.auth_id,
        policy_digest: state.policy_digest_hex(),
        recorded_at: now,
        receipt_kid: state.receipt_key_id.clone(),
        reconciliation: reconciliation.clone(),
    };
    let (raw_json, sig_hex) = state.sign_confirmation_receipt(&receipt).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_CONFIRMATION_SIGN_FAILED",
            "http.error.SWAP_CONFIRMATION_SIGN_FAILED",
        )
    })?;

    if reconciliation.status == RECON_INSUFFICIENT_CONFIRMATION {
        return Ok((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(SignedConfirmationReceipt {
                receipt,
                receipt_json_base64: arkhe_verify_core::rfc9421::base64_encode(&raw_json),
                signature_hex: sig_hex,
            }),
        ));
    }

    let inserted = state
        .writer
        .call(|reply| SolanaSwapWriterCmd::RecordOnchainConfirmation {
            receipt_id: receipt_id.clone(),
            tx_signature: reconciliation.tx_signature.clone(),
            slot: reconciliation.slot,
            confirmation_status: reconciliation.confirmation_status.clone(),
            reconciliation_status: reconciliation.status.clone(),
            report_json: raw_json.clone(),
            signature_hex: sig_hex.clone(),
            recorded_at: now,
            reply,
        })
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_CONFIRMATION_STORE_ERROR",
                "http.error.SWAP_CONFIRMATION_STORE_ERROR",
            )
        })?;
    if !inserted {
        return Err(HttpApiError::with_args(
            StatusCode::CONFLICT,
            locale,
            "SWAP_CONFIRMATION_ALREADY_RECORDED",
            "http.error.SWAP_CONFIRMATION_ALREADY_RECORDED",
            &[("receipt_id", &receipt_id)],
        ));
    }

    let status = if reconciliation.status == RECON_CONFIRMED_WITHIN_POLICY {
        StatusCode::OK
    } else {
        StatusCode::CONFLICT
    };

    Ok((
        status,
        Json(SignedConfirmationReceipt {
            receipt,
            receipt_json_base64: arkhe_verify_core::rfc9421::base64_encode(&raw_json),
            signature_hex: sig_hex,
        }),
    ))
}

async fn get_receipt_confirmation(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
) -> Result<Json<SignedConfirmationReceipt>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let Some(row) = state
        .read_onchain_confirmation(receipt_id)
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?
    else {
        return Err(swap_err(
            StatusCode::NOT_FOUND,
            locale,
            "SWAP_CONFIRMATION_NOT_FOUND",
            "http.error.SWAP_CONFIRMATION_NOT_FOUND",
        ));
    };
    let receipt: SolanaSwapConfirmationReceipt =
        serde_json::from_slice(&row.report_json).map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_CORRUPTED_CONFIRMATION",
                "http.error.SWAP_CORRUPTED_CONFIRMATION",
            )
        })?;
    Ok(Json(SignedConfirmationReceipt {
        receipt,
        receipt_json_base64: arkhe_verify_core::rfc9421::base64_encode(&row.report_json),
        signature_hex: row.signature_hex,
    }))
}

async fn shadow_quote_and_evaluate(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ShadowQuoteAndEvaluateRequest>,
) -> Result<(StatusCode, Json<Value>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let idempotency_key =
        extract_idempotency_key(&headers, req.idempotency_key.as_deref(), locale)?;
    let Some(zerox) = &state.zerox_client else {
        return Err(swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_ZEROX_NOT_CONFIGURED",
            "http.error.SWAP_ZEROX_NOT_CONFIGURED",
        ));
    };

    let now = (state.clock)();
    let settlement_receipt_id = idempotency_key
        .as_ref()
        .map(|k| format!("intent-{k}"))
        .unwrap_or_default();
    if let Some(ref key) = idempotency_key {
        let prepared = state
            .upsert_idempotent_settlement(
                key.clone(),
                settlement_receipt_id.clone(),
                String::new(),
                SwapSettlementPhase::Prepared,
                now,
                None,
            )
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "SWAP_STORE_UNAVAILABLE",
                    "http.error.SWAP_STORE_UNAVAILABLE",
                )
            })?;
        if !prepared.created && prepared.row.phase.blocks_redispatch() {
            return Ok(reconciliation_required_response(&prepared.row, true));
        }
        let dispatched = state
            .upsert_idempotent_settlement(
                key.clone(),
                prepared.row.receipt_id.clone(),
                String::new(),
                SwapSettlementPhase::Dispatched,
                now,
                None,
            )
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "SWAP_STORE_UNAVAILABLE",
                    "http.error.SWAP_STORE_UNAVAILABLE",
                )
            })?;
        if dispatched.row.phase == SwapSettlementPhase::ReconciliationRequired {
            return Ok(reconciliation_required_response(&dispatched.row, true));
        }
    }

    let quote_req = ZeroXQuoteRequest {
        token_in: req
            .token_in
            .unwrap_or_else(|| state.policy.input_mint.clone()),
        token_out: req
            .token_out
            .unwrap_or_else(|| state.policy.output_mint.clone()),
        amount_in: req.amount_in,
        taker: req.taker.unwrap_or_else(|| state.policy.taker.clone()),
        slippage_bps: req.slippage_bps,
    };

    let exchange = match zerox.fetch_swap_instructions(&quote_req).await {
        Ok(ex) => ex,
        Err(err) => {
            if let Some(ref key) = idempotency_key {
                let recon = state
                    .upsert_idempotent_settlement(
                        key.clone(),
                        settlement_receipt_id.clone(),
                        String::new(),
                        SwapSettlementPhase::ReconciliationRequired,
                        (state.clock)(),
                        Some(err),
                    )
                    .await
                    .map_err(|_| {
                        swap_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "SWAP_STORE_UNAVAILABLE",
                            "http.error.SWAP_STORE_UNAVAILABLE",
                        )
                    })?;
                return Ok(reconciliation_required_response(&recon.row, false));
            }
            return Err(swap_err(
                StatusCode::BAD_GATEWAY,
                locale,
                "SWAP_ZEROX_UPSTREAM_FAILED",
                "http.error.SWAP_ZEROX_UPSTREAM_FAILED",
            ));
        }
    };

    // Collect caller-supplied ALTs and deduplicate missing referenced ALTs in original order
    // before running read-only Solana RPC calls concurrently.
    let mut alts = req.address_lookup_tables;
    let fetch_alts = req.fetch_alts.unwrap_or(state.solana_rpc.is_some());
    let mut missing_alt_keys: Vec<String> = Vec::new();
    if fetch_alts && state.solana_rpc.is_some() {
        if let Ok(raw_bytes) = base64_decode_strict(&exchange.response.body_base64) {
            if let Ok(raw_json) = serde_json::from_slice::<Value>(&raw_bytes) {
                if let Ok(normalized) = normalize_raw_0x_payload(&raw_json) {
                    for alt_key in normalized.address_lookup_table_addresses {
                        if alts.iter().any(|a| a.key == alt_key)
                            || missing_alt_keys.iter().any(|k| k == &alt_key)
                        {
                            continue;
                        }
                        missing_alt_keys.push(alt_key);
                    }
                }
            }
        }
    }

    let alts_fut = async {
        if missing_alt_keys.is_empty() {
            return Ok::<Vec<AddressLookupTableSnapshot>, HttpApiError>(Vec::new());
        }
        let Some(rpc) = &state.solana_rpc else {
            return Ok(Vec::new());
        };
        let semaphore = Arc::new(tokio::sync::Semaphore::new(
            MAX_CONCURRENT_SOLANA_RPC_REQUESTS,
        ));
        let mut join_set = tokio::task::JoinSet::new();
        for (idx, alt_key) in missing_alt_keys.iter().cloned().enumerate() {
            let rpc_client = rpc.clone();
            let sem = semaphore.clone();
            join_set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|e| format!("ALT fetch semaphore closed: {e}"));
                let res = match _permit {
                    Ok(_p) => rpc_client.fetch_alt_snapshot(&alt_key).await,
                    Err(e) => Err(e),
                };
                (idx, alt_key, res)
            });
        }

        let mut ordered_results: Vec<Option<(String, Result<AddressLookupTableSnapshot, String>)>> =
            (0..missing_alt_keys.len()).map(|_| None).collect();
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((idx, alt_key, res)) => ordered_results[idx] = Some((alt_key, res)),
                Err(_) => {
                    return Err(swap_err(
                        StatusCode::BAD_GATEWAY,
                        locale,
                        "SWAP_SOLANA_RPC_ALT_FAILED",
                        "http.error.SWAP_SOLANA_RPC_ALT_FAILED",
                    ));
                }
            }
        }

        let mut fetched = Vec::with_capacity(missing_alt_keys.len());
        for slot in ordered_results {
            let (_alt_key, res) = slot.ok_or_else(|| {
                swap_err(
                    StatusCode::BAD_GATEWAY,
                    locale,
                    "SWAP_SOLANA_RPC_ALT_FAILED",
                    "http.error.SWAP_SOLANA_RPC_ALT_FAILED",
                )
            })?;
            let snap = res.map_err(|err| {
                if err.contains("ALT_QUORUM_DIVERGENCE") {
                    swap_err(
                        StatusCode::BAD_GATEWAY,
                        locale,
                        "ALT_QUORUM_DIVERGENCE",
                        "http.error.SWAP_ALT_QUORUM_DIVERGENCE",
                    )
                } else {
                    swap_err(
                        StatusCode::BAD_GATEWAY,
                        locale,
                        "SWAP_SOLANA_RPC_ALT_FAILED",
                        "http.error.SWAP_SOLANA_RPC_ALT_FAILED",
                    )
                }
            })?;
            fetched.push(snap);
        }
        Ok(fetched)
    };

    let blockhash_fut = async {
        match req.recent_blockhash {
            Some(bh) => Ok::<Option<String>, HttpApiError>(Some(bh)),
            None => match &state.solana_rpc {
                Some(rpc) => rpc.get_latest_blockhash().await.map(Some).map_err(|_| {
                    swap_err(
                        StatusCode::BAD_GATEWAY,
                        locale,
                        "SWAP_SOLANA_RPC_BLOCKHASH_FAILED",
                        "http.error.SWAP_SOLANA_RPC_BLOCKHASH_FAILED",
                    )
                }),
                None => Ok(None),
            },
        }
    };

    let (fetched_alts_res, blockhash_res) = tokio::join!(alts_fut, blockhash_fut);
    let fetched_alts = match fetched_alts_res {
        Ok(v) => v,
        Err(err) => {
            if let Some(ref key) = idempotency_key {
                let recon = state
                    .upsert_idempotent_settlement(
                        key.clone(),
                        settlement_receipt_id.clone(),
                        String::new(),
                        SwapSettlementPhase::ReconciliationRequired,
                        (state.clock)(),
                        Some(err.code.to_string()),
                    )
                    .await
                    .map_err(|_| {
                        swap_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "SWAP_STORE_UNAVAILABLE",
                            "http.error.SWAP_STORE_UNAVAILABLE",
                        )
                    })?;
                return Ok(reconciliation_required_response(&recon.row, false));
            }
            return Err(err);
        }
    };
    alts.extend(fetched_alts);
    let recent_blockhash = match blockhash_res {
        Ok(bh) => bh,
        Err(err) => {
            if let Some(ref key) = idempotency_key {
                let recon = state
                    .upsert_idempotent_settlement(
                        key.clone(),
                        settlement_receipt_id.clone(),
                        String::new(),
                        SwapSettlementPhase::ReconciliationRequired,
                        (state.clock)(),
                        Some(err.code.to_string()),
                    )
                    .await
                    .map_err(|_| {
                        swap_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "SWAP_STORE_UNAVAILABLE",
                            "http.error.SWAP_STORE_UNAVAILABLE",
                        )
                    })?;
                return Ok(reconciliation_required_response(&recon.row, false));
            }
            return Err(err);
        }
    };

    let (status, Json(eval_resp)) = evaluate_swap_internal(
        &state,
        EvaluateSwapRequest {
            case_id: req.case_id,
            provenance: exchange.provenance,
            request: exchange.request,
            response: exchange.response,
            compiled_message_base64: None,
            recent_blockhash,
            address_lookup_tables: alts,
        },
        locale,
    )
    .await?;

    if let Some(ref key) = idempotency_key {
        let next_phase = if eval_resp.authorization.is_some() {
            SwapSettlementPhase::Dispatched
        } else {
            SwapSettlementPhase::Compensated
        };
        let _ = state
            .upsert_idempotent_settlement(
                key.clone(),
                settlement_receipt_id,
                String::new(),
                next_phase,
                (state.clock)(),
                if eval_resp.authorization.is_none() {
                    Some(eval_resp.reason_code.clone())
                } else {
                    None
                },
            )
            .await;
    }

    let body = serde_json::to_value(eval_resp).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_RECEIPT_SIGN_FAILED",
            "http.error.SWAP_RECEIPT_SIGN_FAILED",
        )
    })?;
    Ok((status, Json(body)))
}

async fn reconcile_rpc_http(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
    Json(req): Json<ReconcileRpcRequest>,
) -> Result<(StatusCode, Json<Value>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let idempotency_key =
        extract_idempotency_key(&headers, req.idempotency_key.as_deref(), locale)?;
    let Some(rpc) = &state.solana_rpc else {
        return Err(swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_SOLANA_RPC_NOT_CONFIGURED",
            "http.error.SWAP_SOLANA_RPC_NOT_CONFIGURED",
        ));
    };

    let now = (state.clock)();
    let tx_sig = req.tx_signature.trim().to_string();
    if let Some(ref key) = idempotency_key {
        let prepared = state
            .upsert_idempotent_settlement(
                key.clone(),
                receipt_id.clone(),
                tx_sig.clone(),
                SwapSettlementPhase::Prepared,
                now,
                None,
            )
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "SWAP_STORE_UNAVAILABLE",
                    "http.error.SWAP_STORE_UNAVAILABLE",
                )
            })?;
        if !prepared.created && prepared.row.phase.blocks_redispatch() {
            return Ok(reconciliation_required_response(&prepared.row, true));
        }
        let dispatched = state
            .upsert_idempotent_settlement(
                key.clone(),
                prepared.row.receipt_id.clone(),
                tx_sig.clone(),
                SwapSettlementPhase::Dispatched,
                now,
                None,
            )
            .await
            .map_err(|_| {
                swap_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "SWAP_STORE_UNAVAILABLE",
                    "http.error.SWAP_STORE_UNAVAILABLE",
                )
            })?;
        if dispatched.row.phase == SwapSettlementPhase::ReconciliationRequired {
            return Ok(reconciliation_required_response(&dispatched.row, true));
        }
    }

    let evidence = match rpc.fetch_transaction_confirmation(&tx_sig).await {
        Ok(ev) => ev,
        Err(rpc_err) => {
            if let Some(ref key) = idempotency_key {
                let recon = state
                    .upsert_idempotent_settlement(
                        key.clone(),
                        receipt_id.clone(),
                        tx_sig,
                        SwapSettlementPhase::ReconciliationRequired,
                        (state.clock)(),
                        Some(rpc_err),
                    )
                    .await
                    .map_err(|_| {
                        swap_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "SWAP_STORE_UNAVAILABLE",
                            "http.error.SWAP_STORE_UNAVAILABLE",
                        )
                    })?;
                return Ok(reconciliation_required_response(&recon.row, false));
            }
            return Err(swap_err(
                StatusCode::BAD_GATEWAY,
                locale,
                "SWAP_SOLANA_RPC_TX_FAILED",
                "http.error.SWAP_SOLANA_RPC_TX_FAILED",
            ));
        }
    };

    let (status, Json(signed_conf)) =
        confirm_receipt_internal(&state, receipt_id.clone(), evidence, locale).await?;

    if let Some(ref key) = idempotency_key {
        let next_phase = if status == StatusCode::OK {
            SwapSettlementPhase::Committed
        } else if status == StatusCode::UNPROCESSABLE_ENTITY {
            SwapSettlementPhase::ReconciliationRequired
        } else {
            SwapSettlementPhase::Compensated
        };
        let last_err = if status == StatusCode::UNPROCESSABLE_ENTITY {
            Some("CONFIRMATION_NOT_FINALIZED".to_string())
        } else if status != StatusCode::OK {
            Some(signed_conf.receipt.reconciliation.status.clone())
        } else {
            None
        };
        let _ = state
            .upsert_idempotent_settlement(
                key.clone(),
                receipt_id,
                tx_sig,
                next_phase,
                (state.clock)(),
                last_err,
            )
            .await;
    }

    let body = serde_json::to_value(signed_conf).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_CONFIRMATION_SIGN_FAILED",
            "http.error.SWAP_CONFIRMATION_SIGN_FAILED",
        )
    })?;
    Ok((status, Json(body)))
}

/// Strict structural validation of a server-pinned `SolanaSwapPolicy`, returning its BLAKE3 `policyDigest`.
pub fn validate_solana_swap_policy(policy: &SolanaSwapPolicy) -> Result<String, String> {
    if policy.policy_id.trim().is_empty() {
        return Err("policyId must be non-empty".to_string());
    }
    if policy.network.trim().is_empty() {
        return Err("network must be non-empty".to_string());
    }
    if let Some(g) = &policy.genesis_hash {
        base58_decode_32(g).map_err(|e| format!("invalid genesisHash: {e}"))?;
    }
    for (field, val) in [
        ("taker", &policy.taker),
        ("takerInputTokenAccount", &policy.taker_input_token_account),
        ("authorizedRecipient", &policy.authorized_recipient),
        (
            "authorizedDestinationTokenAccount",
            &policy.authorized_destination_token_account,
        ),
        ("inputMint", &policy.input_mint),
        ("outputMint", &policy.output_mint),
    ] {
        base58_decode_32(val).map_err(|e| format!("invalid {field}: {e}"))?;
    }

    let parse_cap = |s: &str, name: &str| -> Result<u64, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{name} must be a non-negative integer string"));
        }
        s.parse::<u64>()
            .map_err(|_| format!("{name} overflows u64"))
    };
    let max_in = parse_cap(&policy.max_input_asset_debit, "maxInputAssetDebit")?;
    let _max_anc = parse_cap(&policy.max_sol_ancillary_debit, "maxSolAncillaryDebit")?;
    let _min_out = parse_cap(&policy.min_output_net_credit, "minOutputNetCredit")?;
    let max_total = match &policy.max_total_sol_debit {
        Some(v) => Some(parse_cap(v, "maxTotalSolDebit")?),
        None => None,
    };

    const NATIVE_WSOL_MINT: &str = "So11111111111111111111111111111111111111112";
    if policy.input_mint == NATIVE_WSOL_MINT {
        let Some(total) = max_total else {
            return Err(
                "maxTotalSolDebit is mandatory when inputMint is native SOL/wSOL".to_string(),
            );
        };
        if total < max_in {
            return Err(format!(
                "maxTotalSolDebit ({total}) must be >= maxInputAssetDebit ({max_in})"
            ));
        }
    }

    for (kid, hex_pk) in &policy.trusted_alt_attester_keys {
        if kid.trim().is_empty() {
            return Err("trustedAltAttesterKeys contains an empty key id".to_string());
        }
        let raw = hex::decode(hex_pk.trim())
            .map_err(|e| format!("trustedAltAttesterKeys[{kid}] invalid hex: {e}"))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| format!("trustedAltAttesterKeys[{kid}] must be 32 bytes"))?;
        VerifyingKey::from_bytes(&arr)
            .map_err(|_| format!("trustedAltAttesterKeys[{kid}] invalid Ed25519 public key"))?;
    }

    for (prog_id, profile) in &policy.covered_swap_programs {
        base58_decode_32(prog_id)
            .map_err(|e| format!("coveredSwapPrograms key '{prog_id}' invalid base58: {e}"))?;
        if profile.name.trim().is_empty() {
            return Err(format!(
                "coveredSwapPrograms[{prog_id}].name must be non-empty"
            ));
        }
        let disc = hex::decode(profile.discriminator_hex.trim()).map_err(|e| {
            format!("coveredSwapPrograms[{prog_id}].discriminatorHex invalid hex: {e}")
        })?;
        if disc.len() != 8 {
            return Err(format!(
                "coveredSwapPrograms[{prog_id}].discriminatorHex must be 8 bytes (16 hex chars)"
            ));
        }
    }

    if let Some(guard) = &policy.trusted_swap_guard_program {
        base58_decode_32(&guard.program_id)
            .map_err(|e| format!("trustedSwapGuardProgram.programId invalid base58: {e}"))?;
        let pre = hex::decode(guard.pre_check_discriminator_hex.trim()).map_err(|e| {
            format!("trustedSwapGuardProgram.preCheckDiscriminatorHex invalid hex: {e}")
        })?;
        let post = hex::decode(guard.post_check_discriminator_hex.trim()).map_err(|e| {
            format!("trustedSwapGuardProgram.postCheckDiscriminatorHex invalid hex: {e}")
        })?;
        if pre.len() != 8 || post.len() != 8 {
            return Err(
                "trustedSwapGuardProgram preCheck/postCheck discriminators must each be 8 bytes (16 hex chars)"
                    .to_string(),
            );
        }
        if pre == post {
            return Err(
                "trustedSwapGuardProgram preCheck and postCheck discriminators must be distinct"
                    .to_string(),
            );
        }
        if guard.allowed_token_programs.is_empty() {
            return Err(
                "trustedSwapGuardProgram.allowedTokenPrograms must be non-empty".to_string(),
            );
        }
        for token_prog in &guard.allowed_token_programs {
            base58_decode_32(token_prog).map_err(|e| {
                format!(
                    "trustedSwapGuardProgram.allowedTokenPrograms '{token_prog}' invalid base58: {e}"
                )
            })?;
            if token_prog != TOKEN_PROGRAM_ID && token_prog != TOKEN_2022_PROGRAM_ID {
                return Err(format!(
                    "trustedSwapGuardProgram.allowedTokenPrograms contains untrusted program '{token_prog}'"
                ));
            }
        }
        if !guard.require_taker_authority
            || !guard.forbid_token_delegate
            || !guard.forbid_close_authority
        {
            return Err(
                "trustedSwapGuardProgram must enforce requireTakerAuthority, forbidTokenDelegate, and forbidCloseAuthority"
                    .to_string(),
            );
        }
    }

    let raw = serde_json::to_vec(policy).map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(21 + raw.len());
    buf.extend_from_slice(b"ARKHE:SWAP-POLICY:v1\0");
    buf.extend_from_slice(&raw);
    Ok(hex::encode(blake3_256(&buf)))
}

/// Complete OpenAPI 3.1.0 specification for the Arkhe x 0x Solana Swap HTTP gateway.
const SOLANA_SWAP_OPENAPI_SPEC: &str = include_str!("../config/solana-swap-openapi.json");

pub fn openapi_spec() -> Value {
    serde_json::from_str(SOLANA_SWAP_OPENAPI_SPEC)
        .expect("embedded config/solana-swap-openapi.json must be valid JSON")
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(ToString::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        headers.insert(HeaderName::from_static("x-request-id"), val);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

async fn get_openapi_spec(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    Ok(Json(openapi_spec()))
}

async fn get_metrics_prometheus(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Response, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let stats = state.read_stats().await.map_err(|_| {
        swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_STORE_UNAVAILABLE",
            "http.error.SWAP_STORE_UNAVAILABLE",
        )
    })?;
    let body = format!(
        concat!(
            "# HELP arkhe_solana_swap_receipts_total Total signed decision receipts committed in SQLite WAL + MMR\n",
            "# TYPE arkhe_solana_swap_receipts_total counter\n",
            "arkhe_solana_swap_receipts_total {}\n",
            "# HELP arkhe_solana_swap_consumed_0x_responses_total Total authenticated 0x HTTP responses consumed once\n",
            "# TYPE arkhe_solana_swap_consumed_0x_responses_total counter\n",
            "arkhe_solana_swap_consumed_0x_responses_total {}\n",
            "# HELP arkhe_solana_swap_issued_authorizations_total Total single-use test authorizations issued\n",
            "# TYPE arkhe_solana_swap_issued_authorizations_total counter\n",
            "arkhe_solana_swap_issued_authorizations_total {}\n",
            "# HELP arkhe_solana_swap_consumed_authorizations_total Total single-use test authorizations consumed at signing boundary\n",
            "# TYPE arkhe_solana_swap_consumed_authorizations_total counter\n",
            "arkhe_solana_swap_consumed_authorizations_total {}\n",
            "# HELP arkhe_solana_swap_signing_boundary_events_total Total signing boundary audit events recorded\n",
            "# TYPE arkhe_solana_swap_signing_boundary_events_total counter\n",
            "arkhe_solana_swap_signing_boundary_events_total {}\n",
            "# HELP arkhe_solana_swap_onchain_confirmations_total Total finalized on-chain confirmation reconciliations recorded\n",
            "# TYPE arkhe_solana_swap_onchain_confirmations_total counter\n",
            "arkhe_solana_swap_onchain_confirmations_total {}\n",
            "# HELP arkhe_solana_swap_pending_reconciliations Pending transactions awaiting automatic finalized reconciliation\n",
            "# TYPE arkhe_solana_swap_pending_reconciliations gauge\n",
            "arkhe_solana_swap_pending_reconciliations {}\n",
            "# HELP arkhe_solana_swap_test_signer_calls_total Dry-run test signer sink invocations\n",
            "# TYPE arkhe_solana_swap_test_signer_calls_total counter\n",
            "arkhe_solana_swap_test_signer_calls_total {}\n",
            "# HELP arkhe_solana_swap_real_signatures_produced_total Must always remain 0 in dry-run gateway\n",
            "# TYPE arkhe_solana_swap_real_signatures_produced_total counter\n",
            "arkhe_solana_swap_real_signatures_produced_total {}\n",
            "# HELP arkhe_solana_swap_broadcast_calls_total Must always remain 0 in dry-run gateway\n",
            "# TYPE arkhe_solana_swap_broadcast_calls_total counter\n",
            "arkhe_solana_swap_broadcast_calls_total {}\n",
        ),
        stats.receipt_count,
        stats.consumed_0x_count,
        stats.issued_auth_count,
        stats.consumed_auth_count,
        stats.signing_boundary_event_count,
        stats.onchain_confirmation_count,
        stats.pending_reconciliation_count,
        state.test_signer_calls.load(Ordering::SeqCst),
        state.real_signatures_produced.load(Ordering::SeqCst),
        state.broadcast_calls.load(Ordering::SeqCst),
    );
    let http_metrics = arkhe_observability::render_metrics();
    let combined = if http_metrics.is_empty() {
        body
    } else {
        format!("{body}{http_metrics}")
    };
    Ok((
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(arkhe_observability::PROMETHEUS_CONTENT_TYPE),
        )],
        combined,
    )
        .into_response())
}

/// Configuration for mounting `/v1/solana/swap/*` into the main `arkhe-runtime` server
/// or standalone gateway binaries.
#[derive(Debug, Clone)]
pub struct SolanaSwapMountConfig {
    pub db_path: PathBuf,
    pub policy_path: PathBuf,
    pub token: String,
    pub keys_dir: Option<PathBuf>,
    pub extra_0x_keys_path: Option<PathBuf>,
    pub zerox_base_url: String,
    pub zerox_api_key: Option<String>,
    pub solana_rpc_url: Option<String>,
    pub alt_observer_key_id: Option<String>,
    pub alt_observer_key_hex: Option<String>,
}

fn decode_hex_32_key(hex_str: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("invalid hex for {label}: {e}"))?;
    raw.try_into()
        .map_err(|_| format!("{label} must be exactly 32 bytes (64 hex chars)"))
}

fn load_or_create_key_for_mount(
    env_var: &str,
    keys_dir: Option<&FsPath>,
    file_name: &str,
) -> Result<SigningKey, String> {
    if let Ok(val) = std::env::var(env_var) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(SigningKey::from_bytes(&decode_hex_32_key(
                trimmed, env_var,
            )?));
        }
    }
    if let Some(dir) = keys_dir {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating keys_dir {}: {e}", dir.display()))?;
        let path = dir.join(file_name);
        if path.exists() {
            let text = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            return Ok(SigningKey::from_bytes(&decode_hex_32_key(
                &text, file_name,
            )?));
        }
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        std::fs::write(&path, hex::encode(seed))
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
        return Ok(SigningKey::from_bytes(&seed));
    }
    let mut seed = [0u8; 32];
    seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    Ok(SigningKey::from_bytes(&seed))
}

/// Builds a validated `SolanaSwapGatewayState` and Axum `Router` ready to merge into `arkhe-runtime`.
pub fn build_mounted_router(
    cfg: &SolanaSwapMountConfig,
) -> Result<(Arc<SolanaSwapGatewayState>, Router), String> {
    if cfg.token.trim().is_empty() {
        return Err("Solana swap gateway token must be non-empty".to_string());
    }
    let policy_raw = std::fs::read_to_string(&cfg.policy_path)
        .map_err(|e| format!("failed reading policy {}: {e}", cfg.policy_path.display()))?;
    let policy: SolanaSwapPolicy = serde_json::from_str(&policy_raw)
        .map_err(|e| format!("invalid SolanaSwapPolicy JSON: {e}"))?;
    let _ = validate_solana_swap_policy(&policy)
        .map_err(|e| format!("policy validation failed: {e}"))?;

    let mut trusted_0x_keys = arkhe_verify_core::rfc9421::official_0x_prod_keys();
    if let Some(extra_path) = &cfg.extra_0x_keys_path {
        let raw = std::fs::read_to_string(extra_path)
            .map_err(|e| format!("failed reading extra 0x keys {}: {e}", extra_path.display()))?;
        let parsed: BTreeMap<String, String> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid extra 0x keys JSON: {e}"))?;
        for (kid, pub_hex) in parsed {
            let bytes = decode_hex_32_key(&pub_hex, &kid)?;
            VerifyingKey::from_bytes(&bytes)
                .map_err(|_| format!("invalid Ed25519 public key for {kid}"))?;
            trusted_0x_keys.insert(kid, bytes);
        }
    }

    if let Some(parent) = cfg.db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating db dir {}: {e}", parent.display()))?;
        }
    }
    let store = SqliteSolanaSwapStore::open(&cfg.db_path)?;

    let auth_signer = load_or_create_key_for_mount(
        "ARKHE_AUTH_KEY_HEX",
        cfg.keys_dir.as_deref(),
        "auth.key.hex",
    )?;
    let receipt_signer = load_or_create_key_for_mount(
        "ARKHE_RECEIPT_KEY_HEX",
        cfg.keys_dir.as_deref(),
        "receipt.key.hex",
    )?;
    let checkpoint_signer = load_or_create_key_for_mount(
        "ARKHE_CHECKPOINT_KEY_HEX",
        cfg.keys_dir.as_deref(),
        "checkpoint.key.hex",
    )?;

    let clock = Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let net = policy.network.clone();
    let gen = policy.genesis_hash.clone();

    let mut state = SolanaSwapGatewayState::new(
        store,
        cfg.token.clone(),
        policy,
        trusted_0x_keys,
        "arkhe-solana-auth-key-1",
        auth_signer,
        "arkhe-solana-receipt-key-1",
        receipt_signer,
        "arkhe-solana-checkpoint-key-1",
        checkpoint_signer,
        clock,
    );

    if let Some(api_key) = cfg
        .zerox_api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state = state.with_zerox_client(ZeroXSwapClient::new(&cfg.zerox_base_url, api_key)?);
    }

    if let Some(rpc_url) = cfg
        .solana_rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mut urls: Vec<String> = rpc_url
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if urls.is_empty() {
            urls.push(rpc_url.to_string());
        }
        let quorum = std::env::var("ARKHE_SOLANA_SWAP_ALT_QUORUM_MIN")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(1);
        let observer = match (
            cfg.alt_observer_key_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            cfg.alt_observer_key_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            (Some(kid), Some(hex_seed)) => Some(AltObserverSigner {
                key_id: kid.to_string(),
                signing_key: SigningKey::from_bytes(&decode_hex_32_key(
                    hex_seed,
                    "ARKHE_ALT_OBSERVER_KEY_HEX",
                )?),
            }),
            _ => None,
        };
        state = state.with_solana_rpc(SolanaRpcReadOnlyClient::new_with_quorum(
            urls, quorum, net, gen, observer,
        )?);
    }

    let state = Arc::new(state);
    let r = router(state.clone());
    Ok((state, r))
}

/// Optional env-driven mount helper for `arkhe-runtime`:
/// returns `Ok(None)` when neither `ARKHE_SOLANA_SWAP_POLICY` nor `ARKHE_SOLANA_SWAP_DB` is set,
/// and fails closed if only one of them is set or validation fails.
pub fn build_router_from_env(
    fallback_token: &str,
) -> Result<Option<(Arc<SolanaSwapGatewayState>, Router)>, String> {
    let policy_env = std::env::var("ARKHE_SOLANA_SWAP_POLICY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let db_env = std::env::var("ARKHE_SOLANA_SWAP_DB")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match (policy_env, db_env) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(
            "both ARKHE_SOLANA_SWAP_POLICY and ARKHE_SOLANA_SWAP_DB must be set together to mount /v1/solana/swap/*"
                .to_string(),
        ),
        (Some(policy_path), Some(db_path)) => {
            let token = std::env::var("ARKHE_SOLANA_SWAP_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| fallback_token.to_string());
            let cfg = SolanaSwapMountConfig {
                db_path: PathBuf::from(db_path),
                policy_path: PathBuf::from(policy_path),
                token,
                keys_dir: std::env::var("ARKHE_SOLANA_SWAP_KEYS_DIR")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from),
                extra_0x_keys_path: std::env::var("ARKHE_SOLANA_SWAP_EXTRA_0X_KEYS")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from),
                zerox_base_url: std::env::var("ARKHE_SOLANA_SWAP_ZEROX_BASE_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "https://api.0x.org".to_string()),
                zerox_api_key: std::env::var("ZEROX_API_KEY").ok(),
                solana_rpc_url: std::env::var("ARKHE_SOLANA_SWAP_RPC_URL").ok(),
                alt_observer_key_id: std::env::var("ARKHE_ALT_OBSERVER_KEY_ID").ok(),
                alt_observer_key_hex: std::env::var("ARKHE_ALT_OBSERVER_KEY_HEX").ok(),
            };
            build_mounted_router(&cfg).map(Some)
        }
    }
}

/// Runs one pass of the automatic Evidence #3 reconciliation worker across all pending tracked
/// transactions in SQLite WAL. Finalized transactions are reconciled via `confirm_receipt_internal`
/// and marked completed; unfinalized or not-yet-indexed transactions remain queued for retry.
pub async fn reconcile_pending_once(
    state: &SolanaSwapGatewayState,
) -> Result<ReconciliationTickSummary, String> {
    let Some(rpc) = &state.solana_rpc else {
        return Ok(ReconciliationTickSummary {
            checked: 0,
            completed: 0,
            deferred: 0,
        });
    };

    let pending = state.read_pending_reconciliations(50).await?;

    let mut summary = ReconciliationTickSummary {
        checked: pending.len(),
        completed: 0,
        deferred: 0,
    };

    if pending.is_empty() {
        return Ok(summary);
    }

    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        MAX_CONCURRENT_SOLANA_RPC_REQUESTS,
    ));
    let mut join_set = tokio::task::JoinSet::new();
    for (idx, row) in pending.iter().enumerate() {
        let tx_sig = row.tx_signature.trim().to_string();
        if tx_sig.is_empty() {
            continue;
        }
        let rpc_client = rpc.clone();
        let sem = semaphore.clone();
        join_set.spawn(async move {
            let res = match sem.acquire_owned().await {
                Ok(_permit) => rpc_client.fetch_transaction_confirmation(&tx_sig).await,
                Err(e) => Err(format!("reconciliation semaphore closed: {e}")),
            };
            (idx, res)
        });
    }

    let mut fetched: Vec<Option<Result<OnChainConfirmationEvidence, String>>> =
        (0..pending.len()).map(|_| None).collect();
    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, res)) = joined {
            fetched[idx] = Some(res);
        }
    }

    for (row, fetched_res) in pending.into_iter().zip(fetched.into_iter()) {
        let now = (state.clock)();
        if row.tx_signature.trim().is_empty() {
            state
                .writer
                .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                    receipt_id: row.receipt_id.clone(),
                    phase: SwapSettlementPhase::ReconciliationRequired,
                    last_error: row.last_error.clone().or_else(|| {
                        Some("MISSING_TX_SIGNATURE_AWAITING_RECONCILIATION".to_string())
                    }),
                    now_unix_seconds: now,
                    reply,
                })
                .await
                .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
            summary.deferred += 1;
            continue;
        }
        let rpc_res = fetched_res
            .unwrap_or_else(|| Err("reconciliation RPC task terminated unexpectedly".to_string()));
        match rpc_res {
            Ok(evidence) => {
                match confirm_receipt_internal(
                    state,
                    row.receipt_id.clone(),
                    evidence,
                    Locale::PtBr,
                )
                .await
                {
                    Ok((status, _)) if status == StatusCode::UNPROCESSABLE_ENTITY => {
                        state
                            .writer
                            .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                                receipt_id: row.receipt_id.clone(),
                                phase: SwapSettlementPhase::ReconciliationRequired,
                                last_error: Some("CONFIRMATION_NOT_FINALIZED".to_string()),
                                now_unix_seconds: now,
                                reply,
                            })
                            .await
                            .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                        summary.deferred += 1;
                    }
                    Ok((status, _)) if status == StatusCode::OK => {
                        state
                            .writer
                            .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                                receipt_id: row.receipt_id.clone(),
                                phase: SwapSettlementPhase::Committed,
                                last_error: None,
                                now_unix_seconds: now,
                                reply,
                            })
                            .await
                            .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                        summary.completed += 1;
                    }
                    Ok(_) => {
                        state
                            .writer
                            .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                                receipt_id: row.receipt_id.clone(),
                                phase: SwapSettlementPhase::Compensated,
                                last_error: Some("RECONCILIATION_POLICY_VIOLATION".to_string()),
                                now_unix_seconds: now,
                                reply,
                            })
                            .await
                            .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                        summary.completed += 1;
                    }
                    Err(err) if err.status == StatusCode::CONFLICT => {
                        // Already confirmed or receipt not eligible -> terminal
                        let terminal_phase = if err.code == "SWAP_CONFIRMATION_ALREADY_RECORDED" {
                            SwapSettlementPhase::Committed
                        } else {
                            SwapSettlementPhase::Compensated
                        };
                        state
                            .writer
                            .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                                receipt_id: row.receipt_id.clone(),
                                phase: terminal_phase,
                                last_error: Some("TERMINAL_CONFLICT".to_string()),
                                now_unix_seconds: now,
                                reply,
                            })
                            .await
                            .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                        summary.completed += 1;
                    }
                    Err(err) => {
                        state
                            .writer
                            .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                                receipt_id: row.receipt_id.clone(),
                                phase: SwapSettlementPhase::ReconciliationRequired,
                                last_error: Some(err.message),
                                now_unix_seconds: now,
                                reply,
                            })
                            .await
                            .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                        summary.deferred += 1;
                    }
                }
            }
            Err(err) => {
                state
                    .writer
                    .call(|reply| SolanaSwapWriterCmd::RecordReconciliationAttempt {
                        receipt_id: row.receipt_id.clone(),
                        phase: SwapSettlementPhase::ReconciliationRequired,
                        last_error: Some(err),
                        now_unix_seconds: now,
                        reply,
                    })
                    .await
                    .map_err(|e| format!("record reconciliation attempt failed: {e:?}"))?;
                summary.deferred += 1;
            }
        }
    }

    Ok(summary)
}

/// Spawns a background Tokio worker polling `reconcile_pending_once` on a fixed interval.
pub fn spawn_reconciliation_worker(
    state: Arc<SolanaSwapGatewayState>,
    interval: std::time::Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let _ = reconcile_pending_once(&state).await;
        }
    })
}

async fn track_tx_for_reconciliation(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Path(receipt_id): Path<String>,
    Json(req): Json<TrackTransactionRequest>,
) -> Result<(StatusCode, Json<Value>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let sig = req.tx_signature.trim();
    if sig.is_empty() || sig.len() > 128 {
        return Err(swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_TX_SIGNATURE",
            "http.error.SWAP_INVALID_TX_SIGNATURE",
        ));
    }

    let Some(stored) = state
        .read_receipt_row(receipt_id.clone())
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?
    else {
        return Err(swap_err(
            StatusCode::NOT_FOUND,
            locale,
            "SWAP_RECEIPT_NOT_FOUND",
            "http.error.SWAP_RECEIPT_NOT_FOUND",
        ));
    };
    let decision: SolanaSwapDecisionReceipt =
        serde_json::from_slice(&stored.leaf_json).map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_CORRUPTED_RECEIPT",
                "http.error.SWAP_CORRUPTED_RECEIPT",
            )
        })?;
    if decision.authorization.is_none() {
        return Err(HttpApiError::with_args(
            StatusCode::CONFLICT,
            locale,
            "SWAP_RECEIPT_CANNOT_TRACK",
            "http.error.SWAP_RECEIPT_CANNOT_TRACK",
            &[
                ("receipt_id", &receipt_id),
                ("verdict", &decision.policy_verdict),
            ],
        ));
    }

    let idempotency_key =
        extract_idempotency_key(&headers, req.idempotency_key.as_deref(), locale)?
            .unwrap_or_else(|| format!("track-tx:{receipt_id}"));
    let now = (state.clock)();
    let outcome = state
        .upsert_idempotent_settlement(
            idempotency_key.clone(),
            receipt_id.clone(),
            sig.to_string(),
            SwapSettlementPhase::Dispatched,
            now,
            None,
        )
        .await
        .map_err(|_| {
            swap_err(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "SWAP_STORE_UNAVAILABLE",
                "http.error.SWAP_STORE_UNAVAILABLE",
            )
        })?;
    if !outcome.created {
        if outcome.row.idempotency_key == idempotency_key
            && outcome.row.phase == SwapSettlementPhase::ReconciliationRequired
        {
            return Ok((
                StatusCode::ACCEPTED,
                Json(json!({
                    "tracked": true,
                    "receiptId": outcome.row.receipt_id,
                    "txSignature": outcome.row.tx_signature,
                    "enqueuedAt": outcome.row.enqueued_at,
                    "idempotencyKey": outcome.row.idempotency_key,
                    "settlementPhase": outcome.row.phase.as_str(),
                })),
            ));
        }
        return Err(HttpApiError::with_args(
            StatusCode::CONFLICT,
            locale,
            "SWAP_RECEIPT_ALREADY_TRACKED",
            "http.error.SWAP_RECEIPT_ALREADY_TRACKED",
            &[("receipt_id", &receipt_id)],
        ));
    }

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "tracked": true,
            "receiptId": receipt_id,
            "txSignature": sig,
            "enqueuedAt": now,
            "idempotencyKey": outcome.row.idempotency_key,
            "settlementPhase": outcome.row.phase.as_str(),
        })),
    ))
}

async fn list_pending_reconciliations_http(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let rows = state.read_pending_reconciliations(200).await.map_err(|_| {
        swap_err(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "SWAP_STORE_UNAVAILABLE",
            "http.error.SWAP_STORE_UNAVAILABLE",
        )
    })?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "receiptId": r.receipt_id,
                "idempotencyKey": r.idempotency_key,
                "txSignature": r.tx_signature,
                "phase": r.phase.as_str(),
                "enqueuedAt": r.enqueued_at,
                "updatedAt": r.updated_at,
                "attempts": r.attempts,
                "lastError": r.last_error,
                "completed": r.completed,
            })
        })
        .collect();
    Ok(Json(json!({
        "count": items.len(),
        "pending": items,
    })))
}

fn validate_spl_token_accounts_before_wrap(
    policy: &SolanaSwapPolicy,
    guard: &arkhe_verify_core::solana_swap::SwapGuardProgramProfile,
    snapshots: &[SplTokenAccountSnapshot],
    locale: Locale,
) -> Result<(), HttpApiError> {
    let taker_bytes = base58_decode_32(&policy.taker).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_INVALID_POLICY_BOUND",
            "http.error.SWAP_INVALID_POLICY_BOUND",
        )
    })?;
    let input_mint_bytes = base58_decode_32(&policy.input_mint).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_INVALID_POLICY_BOUND",
            "http.error.SWAP_INVALID_POLICY_BOUND",
        )
    })?;
    let output_mint_bytes = base58_decode_32(&policy.output_mint).map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_INVALID_POLICY_BOUND",
            "http.error.SWAP_INVALID_POLICY_BOUND",
        )
    })?;

    let mut by_pubkey: BTreeMap<&str, &SplTokenAccountSnapshot> = BTreeMap::new();
    for snap in snapshots {
        if by_pubkey.insert(snap.pubkey.as_str(), snap).is_some() {
            return Err(swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_INVALID_SPL_ACCOUNT",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Snapshot SPL duplicado para a conta '{}'.",
                    snap.pubkey
                )),
            ));
        }
    }

    let check_snapshot = |snap: &SplTokenAccountSnapshot,
                          expected_mint: Option<&[u8; 32]>|
     -> Result<(), HttpApiError> {
        let program_owner_bytes = base58_decode_32(&snap.program_owner).map_err(|_| {
            swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_UNTRUSTED_TOKEN_PROGRAM",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "programOwner inválido '{}' na conta SPL '{}'.",
                    snap.program_owner, snap.pubkey
                )),
            )
        })?;
        if !is_trusted_spl_token_program(&program_owner_bytes)
            || !guard
                .allowed_token_programs
                .iter()
                .any(|allowed| allowed == &snap.program_owner)
        {
            return Err(swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_UNTRUSTED_TOKEN_PROGRAM",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Conta SPL '{}' pertence a programa não confiável '{}'.",
                    snap.pubkey, snap.program_owner
                )),
            ));
        }

        let raw_data = base64_decode_strict(&snap.data_base64).map_err(|_| {
            swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_INVALID_SPL_ACCOUNT",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "dataBase64 inválido na conta SPL '{}'.",
                    snap.pubkey
                )),
            )
        })?;
        let parsed = parse_spl_token_account_full(&raw_data).map_err(|err| {
            let detail = match err {
                GuardError::InvalidSplTokenAccount => format!(
                    "Layout binário SPL inválido ou truncado na conta '{}'.",
                    snap.pubkey
                ),
                other => format!(
                    "Falha ao inspecionar conta SPL '{}': {other:?}.",
                    snap.pubkey
                ),
            };
            swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_INVALID_SPL_ACCOUNT",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field("detail", Value::String(detail))
        })?;

        if let Some(mint) = expected_mint {
            if &parsed.mint != mint {
                return Err(swap_err(
                    StatusCode::FORBIDDEN,
                    locale,
                    "SWAP_GUARD_SPL_MINT_MISMATCH",
                    "http.error.SWAP_GUARD_BRACKET_FAILED",
                )
                .with_field(
                    "detail",
                    Value::String(format!(
                        "Mint da conta SPL '{}' diverge da política.",
                        snap.pubkey
                    )),
                ));
            }
        }
        if parsed.owner != taker_bytes {
            return Err(swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_UNTRUSTED_SPL_OWNER",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Autoridade (owner) da conta SPL '{}' diverge do taker '{}'.",
                    snap.pubkey, policy.taker
                )),
            ));
        }
        if parsed.delegate.is_some() || parsed.delegated_amount != 0 {
            return Err(swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_UNTRUSTED_SPL_DELEGATE",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Conta SPL '{}' possui delegate ativo ou delegated_amount não nulo.",
                    snap.pubkey
                )),
            ));
        }
        if parsed.close_authority.is_some() {
            return Err(swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_UNTRUSTED_CLOSE_AUTHORITY",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Conta SPL '{}' possui closeAuthority configurado.",
                    snap.pubkey
                )),
            ));
        }
        Ok(())
    };

    let src_snap = by_pubkey
        .get(policy.taker_input_token_account.as_str())
        .copied()
        .ok_or_else(|| {
            swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_SPL_ACCOUNT_MISSING",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Snapshot SPL obrigatório ausente para takerInputTokenAccount '{}'.",
                    policy.taker_input_token_account
                )),
            )
        })?;
    check_snapshot(src_snap, Some(&input_mint_bytes))?;

    let dst_snap = by_pubkey
        .get(policy.authorized_destination_token_account.as_str())
        .copied()
        .ok_or_else(|| {
            swap_err(
                StatusCode::FORBIDDEN,
                locale,
                "SWAP_GUARD_SPL_ACCOUNT_MISSING",
                "http.error.SWAP_GUARD_BRACKET_FAILED",
            )
            .with_field(
                "detail",
                Value::String(format!(
                    "Snapshot SPL obrigatório ausente para authorizedDestinationTokenAccount '{}'.",
                    policy.authorized_destination_token_account
                )),
            )
        })?;
    check_snapshot(dst_snap, Some(&output_mint_bytes))?;

    for snap in snapshots {
        if snap.pubkey == policy.taker_input_token_account
            || snap.pubkey == policy.authorized_destination_token_account
        {
            continue;
        }
        check_snapshot(snap, None)?;
    }

    Ok(())
}

async fn wrap_with_guard_http(
    State(state): State<Arc<SolanaSwapGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<WrapWithGuardRequest>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let Some(guard) = &state.policy.trusted_swap_guard_program else {
        return Err(swap_err(
            StatusCode::CONFLICT,
            locale,
            "SWAP_GUARD_NOT_CONFIGURED",
            "http.error.SWAP_GUARD_NOT_CONFIGURED",
        ));
    };

    // Fail-closed pre-check: reject untrusted SPL program owner, owner != taker,
    // delegate != None / delegated_amount != 0, or close_authority != None BEFORE
    // building guard brackets or compiling MessageV0.
    validate_spl_token_accounts_before_wrap(&state.policy, guard, &req.spl_token_accounts, locale)?;

    let raw_json: Value = match (&req.response_body_base64, req.swap_instructions_payload) {
        (Some(b64), _) => {
            let bytes = base64_decode_strict(b64).map_err(|_| {
                swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_BODY_BASE64",
                    "http.error.SWAP_INVALID_BODY_BASE64",
                )
            })?;
            serde_json::from_slice(&bytes).map_err(|_| {
                swap_err(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "SWAP_INVALID_0X_JSON",
                    "http.error.SWAP_INVALID_0X_JSON",
                )
            })?
        }
        (None, Some(v)) => v,
        (None, None) => {
            return Err(swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                "SWAP_MISSING_BODY_OR_INSTRUCTIONS",
                "http.error.SWAP_MISSING_BODY_OR_INSTRUCTIONS",
            ));
        }
    };
    let normalized = normalize_raw_0x_payload(&raw_json).map_err(|_| {
        swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_INVALID_0X_PAYLOAD",
            "http.error.SWAP_INVALID_0X_PAYLOAD",
        )
    })?;

    let max_in: u64 = state.policy.max_input_asset_debit.parse().map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_INVALID_POLICY_BOUND",
            "http.error.SWAP_INVALID_POLICY_BOUND",
        )
    })?;
    let min_out: u64 = state.policy.min_output_net_credit.parse().map_err(|_| {
        swap_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            locale,
            "SWAP_INVALID_POLICY_BOUND",
            "http.error.SWAP_INVALID_POLICY_BOUND",
        )
    })?;
    let max_total_sol: u64 = match &state.policy.max_total_sol_debit {
        Some(v) => v.parse().map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_INVALID_POLICY_BOUND",
                "http.error.SWAP_INVALID_POLICY_BOUND",
            )
        })?,
        None => state.policy.max_sol_ancillary_debit.parse().map_err(|_| {
            swap_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                locale,
                "SWAP_INVALID_POLICY_BOUND",
                "http.error.SWAP_INVALID_POLICY_BOUND",
            )
        })?,
    };

    let (pre_ix, post_ix) = build_guard_bracket_instructions(
        guard,
        &state.policy.taker,
        &req.guard_state_pda,
        &state.policy.taker_input_token_account,
        &state.policy.authorized_destination_token_account,
        &state.policy.input_mint,
        &state.policy.output_mint,
        max_in,
        min_out,
        max_total_sol,
    )
    .map_err(|_| {
        swap_err(
            StatusCode::BAD_REQUEST,
            locale,
            "SWAP_GUARD_BRACKET_FAILED",
            "http.error.SWAP_GUARD_BRACKET_FAILED",
        )
    })?;

    let mut wrapped_ixs = Vec::with_capacity(normalized.instructions.len() + 2);
    wrapped_ixs.push(pre_ix);
    wrapped_ixs.extend(normalized.instructions);
    wrapped_ixs.push(post_ix);

    let wrapped_payload = Raw0xSwapPayload {
        network: normalized.network,
        genesis_hash: normalized.genesis_hash,
        address_lookup_table_addresses: normalized.address_lookup_table_addresses,
        instructions: wrapped_ixs,
    };

    let artifact = compile_solana_message_v0(
        &state.policy.taker,
        &req.recent_blockhash,
        &wrapped_payload,
        &req.address_lookup_tables,
    )
    .map_err(|err| {
        if is_tx_size_exceeded_error(&err) {
            swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                SWAP_TX_SIZE_EXCEEDS_SOLANA_LIMIT,
                "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
            )
            .with_field("detail", Value::String(err))
        } else {
            swap_err(
                StatusCode::BAD_REQUEST,
                locale,
                "SWAP_MESSAGE_V0_COMPILE_FAILED",
                "http.error.SWAP_MESSAGE_V0_COMPILE_FAILED",
            )
        }
    })?;

    Ok(Json(json!({
        "guardProgramId": guard.program_id,
        "guardStatePda": req.guard_state_pda,
        "enforcedBounds": {
            "maxInputAssetDebit": max_in.to_string(),
            "minOutputNetCredit": min_out.to_string(),
            "maxTotalSolDebit": max_total_sol.to_string(),
        },
        "instructionCount": wrapped_payload.instructions.len(),
        "compiledMessageBase64": artifact.compiled_message_base64,
        "sha256": artifact.sha256,
        "blake3": artifact.blake3,
        "byteLength": artifact.byte_length,
        "serializedTxByteLength": artifact.serialized_tx_byte_length,
        "staticAccountCount": artifact.static_account_count,
        "altLookupCount": artifact.alt_lookup_count,
    })))
}

pub fn router(state: Arc<SolanaSwapGatewayState>) -> Router {
    let app = Router::new()
        .route("/v1/solana/swap/health", get(health))
        .route("/v1/solana/swap/metrics", get(get_metrics_prometheus))
        .route("/v1/solana/swap/openapi.json", get(get_openapi_spec))
        .route("/v1/solana/swap/public-keys", get(get_public_keys))
        .route("/v1/solana/swap/policy", get(get_policy))
        .route("/v1/solana/swap/checkpoint", get(get_checkpoint))
        .route("/v1/solana/swap/compile", post(compile_message_http))
        .route(
            "/v1/solana/swap/wrap-with-guard",
            post(wrap_with_guard_http),
        )
        .route("/v1/solana/swap/evaluate", post(evaluate_swap))
        .route(
            "/v1/solana/swap/shadow-quote-and-evaluate",
            post(shadow_quote_and_evaluate),
        )
        .route("/v1/solana/swap/signing-boundary", post(signing_boundary))
        .route(
            "/v1/solana/swap/signing-boundary/events",
            get(list_signing_boundary_events),
        )
        .route("/v1/solana/swap/receipts", get(list_receipts))
        .route(
            "/v1/solana/swap/receipts/{receipt_id}/bundle",
            get(get_receipt_bundle),
        )
        .route(
            "/v1/solana/swap/receipts/{receipt_id}/confirm",
            post(confirm_receipt_onchain),
        )
        .route(
            "/v1/solana/swap/receipts/{receipt_id}/reconcile-rpc",
            post(reconcile_rpc_http),
        )
        .route(
            "/v1/solana/swap/receipts/{receipt_id}/track-tx",
            post(track_tx_for_reconciliation),
        )
        .route(
            "/v1/solana/swap/reconciliations/pending",
            get(list_pending_reconciliations_http),
        )
        .route(
            "/v1/solana/swap/receipts/{receipt_id}/confirmation",
            get(get_receipt_confirmation),
        )
        .route("/v1/solana/swap/verify-bundle", post(verify_bundle_http))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state);
    arkhe_observability::apply_http_metrics_layer(app, "arkhe-solana-swap-gateway")
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_verify_core::rfc9421::{base64_encode, sign_0x_http_response};
    use arkhe_verify_core::solana_swap::{
        base58_encode, CoveredSwapProgramProfile, Raw0xAccountMeta, Raw0xInstruction,
        TOKEN_PROGRAM_ID,
    };
    use axum::body::{to_bytes, Body};
    use axum::http::Request as HttpRequest;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::time::Duration;
    use tower::ServiceExt;

    const TEST_TOKEN: &str = "test-idempotent-settlement-token";
    const TEST_0X_KID: &str = "0x-test-key-idem-1";
    const FIXED_NOW: i64 = 1_760_000_000;

    fn test_key(seed: u8) -> [u8; 32] {
        let mut out = [seed; 32];
        out[0] = seed.wrapping_add(1);
        out
    }

    fn build_policy() -> (
        SolanaSwapPolicy,
        String,
        String,
        String,
        String,
        String,
        String,
    ) {
        let taker = base58_encode(&test_key(10));
        let taker_in_ata = base58_encode(&test_key(11));
        let recipient = base58_encode(&test_key(12));
        let dest_ata = base58_encode(&test_key(13));
        let input_mint = base58_encode(&test_key(14));
        let output_mint = base58_encode(&test_key(15));
        let router_prog = base58_encode(&test_key(16));

        let mut covered = BTreeMap::new();
        covered.insert(
            router_prog.clone(),
            CoveredSwapProgramProfile {
                name: "CoveredDirectAmmV1".to_string(),
                discriminator_hex: "a1b2c3d4e5f60718".to_string(),
                guarantees: vec!["atomic debit <= amountIn and credit >= minAmountOut".to_string()],
            },
        );

        let policy = SolanaSwapPolicy {
            policy_id: "solana-idempotent-settlement-test-v1".to_string(),
            network: "solana-mainnet-beta".to_string(),
            genesis_hash: None,
            taker: taker.clone(),
            taker_input_token_account: taker_in_ata.clone(),
            authorized_recipient: recipient.clone(),
            authorized_destination_token_account: dest_ata.clone(),
            input_mint: input_mint.clone(),
            output_mint: output_mint.clone(),
            max_input_asset_debit: "100000000".to_string(),
            max_sol_ancillary_debit: "1000000".to_string(),
            max_total_sol_debit: None,
            min_output_net_credit: "95000000".to_string(),
            trusted_alt_attester_keys: BTreeMap::new(),
            covered_swap_programs: covered,
            trusted_swap_guard_program: None,
        };
        (
            policy,
            taker,
            taker_in_ata,
            recipient,
            dest_ata,
            input_mint,
            router_prog,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_0x_exchange(
        signer: &SigningKey,
        taker: &str,
        taker_in_ata: &str,
        dest_ata: &str,
        input_mint: &str,
        output_mint: &str,
        router_prog: &str,
        nonce: &str,
    ) -> (HttpRequestEvidence, HttpResponseEvidence, String) {
        let mut ix_data = hex::decode("a1b2c3d4e5f60718").unwrap();
        ix_data.extend_from_slice(&80_000_000u64.to_le_bytes());
        ix_data.extend_from_slice(&96_000_000u64.to_le_bytes());

        let pool_in = base58_encode(&test_key(41));
        let pool_out = base58_encode(&test_key(42));

        let payload = Raw0xSwapPayload {
            network: Some("solana-mainnet-beta".to_string()),
            genesis_hash: None,
            address_lookup_table_addresses: vec![],
            instructions: vec![Raw0xInstruction {
                program_id: router_prog.to_string(),
                accounts: vec![
                    Raw0xAccountMeta {
                        pubkey: taker.to_string(),
                        is_signer: true,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: taker_in_ata.to_string(),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: dest_ata.to_string(),
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: input_mint.to_string(),
                        is_signer: false,
                        is_writable: false,
                    },
                    Raw0xAccountMeta {
                        pubkey: output_mint.to_string(),
                        is_signer: false,
                        is_writable: false,
                    },
                    Raw0xAccountMeta {
                        pubkey: pool_in,
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: pool_out,
                        is_signer: false,
                        is_writable: true,
                    },
                    Raw0xAccountMeta {
                        pubkey: TOKEN_PROGRAM_ID.to_string(),
                        is_signer: false,
                        is_writable: false,
                    },
                ],
                data: base64_encode(&ix_data),
            }],
        };

        let req_bytes = serde_json::to_vec(&json!({ "nonce": nonce })).unwrap();
        let res_bytes = serde_json::to_vec(&payload).unwrap();
        let (req_ev, res_ev) = sign_0x_http_response(
            HttpRequestEvidence {
                method: "POST".to_string(),
                authority: "127.0.0.1".to_string(),
                path: "/solana/swap-instructions".to_string(),
                query: Some("?".to_string()),
                headers: BTreeMap::new(),
                body_base64: base64_encode(&req_bytes),
            },
            HttpResponseEvidence {
                status: 200,
                headers: BTreeMap::new(),
                body_base64: base64_encode(&res_bytes),
            },
            signer,
            TEST_0X_KID,
            FIXED_NOW,
        )
        .expect("sign 0x response");

        let blockhash = base58_encode(&test_key(99));
        let compiled = compile_solana_message_v0(taker, &blockhash, &payload, &[]).unwrap();
        (req_ev, res_ev, compiled.compiled_message_base64)
    }

    async fn post_http_with_idem(
        app: &Router,
        uri: &str,
        body: &Value,
        idempotency_key: Option<&str>,
    ) -> (StatusCode, Value) {
        let mut builder = HttpRequest::builder()
            .method("POST")
            .uri(uri)
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {TEST_TOKEN}"));
        if let Some(key) = idempotency_key {
            builder = builder.header("idempotency-key", key);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    async fn get_http(app: &Router, uri: &str) -> (StatusCode, Value) {
        let req = HttpRequest::builder()
            .method("GET")
            .uri(uri)
            .header("authorization", format!("Bearer {TEST_TOKEN}"))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn retry_with_same_idempotency_key_after_rpc_timeout_enters_reconciliation_required_without_duplicate_dispatch(
    ) {
        let (policy, taker, taker_in_ata, recipient, dest_ata, input_mint, router_prog) =
            build_policy();
        let output_mint = policy.output_mint.clone();

        let zerox_signer = SigningKey::from_bytes(&[41; 32]);
        let (req_ev, res_ev, compiled_b64) = build_signed_0x_exchange(
            &zerox_signer,
            &taker,
            &taker_in_ata,
            &dest_ata,
            &input_mint,
            &output_mint,
            &router_prog,
            "idem-eval-1",
        );

        let rpc_timeout_enabled = Arc::new(AtomicBool::new(true));
        let rpc_finalized = Arc::new(AtomicBool::new(false));
        let get_tx_calls = Arc::new(AtomicUsize::new(0));
        let blockhash_calls = Arc::new(AtomicUsize::new(0));
        let zerox_calls = Arc::new(AtomicUsize::new(0));

        let confirmed_msg_b64 = Arc::new(compiled_b64.clone());

        // Mock Solana RPC server supporting deterministic timeout -> unfinalized -> finalized.
        let rpc_timeout_c = rpc_timeout_enabled.clone();
        let rpc_finalized_c = rpc_finalized.clone();
        let get_tx_calls_c = get_tx_calls.clone();
        let blockhash_calls_c = blockhash_calls.clone();
        let msg_b64_c = confirmed_msg_b64.clone();
        let taker_c = taker.clone();
        let taker_in_c = taker_in_ata.clone();
        let dest_c = dest_ata.clone();
        let in_mint_c = input_mint.clone();
        let out_mint_c = output_mint.clone();
        let rpc_app = Router::new().route(
            "/",
            post(move |Json(payload): Json<Value>| {
                let rpc_timeout = rpc_timeout_c.clone();
                let rpc_finalized = rpc_finalized_c.clone();
                let get_tx_calls = get_tx_calls_c.clone();
                let blockhash_calls = blockhash_calls_c.clone();
                let msg_b64 = msg_b64_c.clone();
                let taker = taker_c.clone();
                let taker_in = taker_in_c.clone();
                let dest = dest_c.clone();
                let in_mint = in_mint_c.clone();
                let out_mint = out_mint_c.clone();
                async move {
                    let method = payload["method"].as_str().unwrap_or("");
                    match method {
                        "getLatestBlockhash" => {
                            blockhash_calls.fetch_add(1, Ordering::SeqCst);
                            if rpc_timeout.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(450)).await;
                            }
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "context": { "slot": 100 },
                                    "value": { "blockhash": base58_encode(&test_key(99)) }
                                }
                            }))
                        }
                        "getTransaction" => {
                            get_tx_calls.fetch_add(1, Ordering::SeqCst);
                            if rpc_timeout.load(Ordering::SeqCst) {
                                tokio::time::sleep(Duration::from_millis(450)).await;
                            }
                            if !rpc_finalized.load(Ordering::SeqCst) {
                                return Json(json!({
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "result": null
                                }));
                            }
                            let wire_bytes = base64_decode_strict(&msg_b64).unwrap();
                            // Build a minimal VersionedTransaction wire payload: [1 sig_count, 64B zero sig, MessageV0].
                            let mut tx_wire = Vec::with_capacity(65 + wire_bytes.len());
                            tx_wire.push(1u8);
                            tx_wire.extend_from_slice(&[0u8; 64]);
                            tx_wire.extend_from_slice(&wire_bytes);
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "result": {
                                    "slot": 4242,
                                    "blockTime": FIXED_NOW + 4,
                                    "confirmationStatus": "finalized",
                                    "transaction": [base64_encode(&tx_wire), "base64"],
                                    "meta": {
                                        "err": null,
                                        "fee": 5000,
                                        "preBalances":  [1_000_000_000u64, 2_039_280, 2_039_280, 2_039_280, 2_039_280, 1, 1, 1, 1],
                                        "postBalances": [  999_995_000u64, 2_039_280, 2_039_280, 2_039_280, 2_039_280, 1, 1, 1, 1],
                                        "preTokenBalances": [
                                            {
                                                "accountIndex": 1,
                                                "mint": in_mint,
                                                "owner": taker,
                                                "uiTokenAmount": { "amount": "200000000" }
                                            },
                                            {
                                                "accountIndex": 2,
                                                "mint": out_mint,
                                                "owner": recipient,
                                                "uiTokenAmount": { "amount": "0" }
                                            }
                                        ],
                                        "postTokenBalances": [
                                            {
                                                "accountIndex": 1,
                                                "mint": in_mint,
                                                "owner": taker,
                                                "uiTokenAmount": { "amount": "120000000" }
                                            },
                                            {
                                                "accountIndex": 2,
                                                "mint": out_mint,
                                                "owner": recipient,
                                                "uiTokenAmount": { "amount": "98000000" }
                                            }
                                        ],
                                        "loadedAddresses": { "writable": [], "readonly": [] },
                                        "_debugAccounts": [taker_in, dest]
                                    }
                                }
                            }))
                        }
                        _ => Json(json!({ "jsonrpc": "2.0", "id": 1, "result": null })),
                    }
                }
            }),
        );
        let rpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rpc_addr = rpc_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(rpc_listener, rpc_app).await;
        });

        // Mock 0x server for shadow-quote-and-evaluate timeout test.
        let zerox_calls_c = zerox_calls.clone();
        let zerox_res_body = base64_decode_strict(&res_ev.body_base64).unwrap();
        let zerox_app = Router::new().route(
            "/solana/swap-instructions",
            post(move || {
                let calls = zerox_calls_c.clone();
                let body = zerox_res_body.clone();
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, body)
                }
            }),
        );
        let zerox_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let zerox_addr = zerox_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(zerox_listener, zerox_app).await;
        });

        let dir = std::env::temp_dir().join(format!(
            "arkhe-solana-gw-idem-timeout-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("swap.sqlite");
        let store = SqliteSolanaSwapStore::open(&db_path).expect("open sqlite store");

        let mut trusted_0x = BTreeMap::new();
        trusted_0x.insert(
            TEST_0X_KID.to_string(),
            zerox_signer.verifying_key().to_bytes(),
        );
        let rpc_client = SolanaRpcReadOnlyClient::new(
            format!("http://{rpc_addr}"),
            "solana-mainnet-beta",
            None,
            None,
        )
        .unwrap()
        .with_request_timeout(Duration::from_millis(150))
        .unwrap();
        let zerox_client =
            ZeroXSwapClient::new(format!("http://{zerox_addr}"), "test-api-key").unwrap();

        let state = Arc::new(
            SolanaSwapGatewayState::new(
                store,
                TEST_TOKEN,
                policy,
                trusted_0x,
                "auth-key-1",
                SigningKey::from_bytes(&[31; 32]),
                "receipt-key-1",
                SigningKey::from_bytes(&[32; 32]),
                "checkpoint-key-1",
                SigningKey::from_bytes(&[33; 32]),
                Arc::new(|| FIXED_NOW),
            )
            .with_solana_rpc(rpc_client)
            .with_zerox_client(zerox_client),
        );
        let app = router(state.clone());

        // Part A: shadow-quote-and-evaluate RPC timeout with Idempotency-Key -> RECONCILIATION_REQUIRED,
        // and retry with same key MUST return existing RECONCILIATION_REQUIRED without second dispatch or auth.
        let shadow_idem = "idem-shadow-rpc-timeout-001";
        let (s1_st, s1_json) = post_http_with_idem(
            &app,
            "/v1/solana/swap/shadow-quote-and-evaluate",
            &json!({ "caseId": "shadow-timeout-case", "amountIn": 80_000_000 }),
            Some(shadow_idem),
        )
        .await;
        assert_eq!(s1_st, StatusCode::ACCEPTED);
        assert_eq!(s1_json["status"], "RECONCILIATION_REQUIRED");
        assert_eq!(s1_json["settlementPhase"], "RECONCILIATION_REQUIRED");
        assert_eq!(s1_json["idempotencyKey"], shadow_idem);
        assert!(s1_json["authorization"].is_null());
        assert_eq!(s1_json["duplicateDispatchBlocked"], false);
        assert_eq!(zerox_calls.load(Ordering::SeqCst), 1);
        assert_eq!(blockhash_calls.load(Ordering::SeqCst), 1);

        let (s2_st, s2_json) = post_http_with_idem(
            &app,
            "/v1/solana/swap/shadow-quote-and-evaluate",
            &json!({ "caseId": "shadow-timeout-case", "amountIn": 80_000_000 }),
            Some(shadow_idem),
        )
        .await;
        assert_eq!(s2_st, StatusCode::ACCEPTED);
        assert_eq!(s2_json["status"], "RECONCILIATION_REQUIRED");
        assert_eq!(s2_json["settlementPhase"], "RECONCILIATION_REQUIRED");
        assert_eq!(s2_json["idempotencyKey"], shadow_idem);
        assert!(s2_json["authorization"].is_null());
        assert_eq!(s2_json["duplicateDispatchBlocked"], true);
        assert_eq!(
            zerox_calls.load(Ordering::SeqCst),
            1,
            "retry after RPC timeout must not invoke 0x upstream a second time"
        );
        assert_eq!(
            blockhash_calls.load(Ordering::SeqCst),
            1,
            "retry after RPC timeout must not invoke Solana RPC a second time"
        );

        // Part B: Evaluate eligible swap receipt, then reconcile-rpc hits RPC timeout with Idempotency-Key.
        let (eval_st, eval_json) = post_http_with_idem(
            &app,
            "/v1/solana/swap/evaluate",
            &json!({
                "caseId": "eligible-for-reconcile-timeout",
                "provenance": "test-fixture",
                "request": req_ev,
                "response": res_ev,
                "compiledMessageBase64": compiled_b64,
                "addressLookupTables": [],
            }),
            None,
        )
        .await;
        assert_eq!(eval_st, StatusCode::OK);
        let receipt_id = eval_json["receiptId"].as_str().unwrap().to_string();
        assert!(eval_json["authorization"].is_object());

        let reconcile_idem = "idem-reconcile-rpc-timeout-001";
        let tx_sig = "5TimeoutTxSig111111111111111111111111111111111111111111111111111";
        let reconcile_uri = format!("/v1/solana/swap/receipts/{receipt_id}/reconcile-rpc");

        // 1st HTTP call hits real RPC timeout -> enters RECONCILIATION_REQUIRED.
        let (r1_st, r1_json) = post_http_with_idem(
            &app,
            &reconcile_uri,
            &json!({ "txSignature": tx_sig }),
            Some(reconcile_idem),
        )
        .await;
        assert_eq!(r1_st, StatusCode::ACCEPTED);
        assert_eq!(r1_json["status"], "RECONCILIATION_REQUIRED");
        assert_eq!(r1_json["settlementPhase"], "RECONCILIATION_REQUIRED");
        assert_eq!(r1_json["idempotencyKey"], reconcile_idem);
        assert_eq!(r1_json["receiptId"], receipt_id);
        assert_eq!(r1_json["duplicateDispatchBlocked"], false);
        assert_eq!(get_tx_calls.load(Ordering::SeqCst), 1);

        // 2nd HTTP call with SAME idempotency_key returns existing RECONCILIATION_REQUIRED
        // WITHOUT issuing a second RPC submission or second authorization.
        let (r2_st, r2_json) = post_http_with_idem(
            &app,
            &reconcile_uri,
            &json!({ "txSignature": tx_sig }),
            Some(reconcile_idem),
        )
        .await;
        assert_eq!(r2_st, StatusCode::ACCEPTED);
        assert_eq!(r2_json["status"], "RECONCILIATION_REQUIRED");
        assert_eq!(r2_json["settlementPhase"], "RECONCILIATION_REQUIRED");
        assert_eq!(r2_json["idempotencyKey"], reconcile_idem);
        assert_eq!(r2_json["receiptId"], receipt_id);
        assert_eq!(r2_json["duplicateDispatchBlocked"], true);
        assert_eq!(
            get_tx_calls.load(Ordering::SeqCst),
            1,
            "duplicate retry with same idempotency_key must not re-dispatch RPC"
        );

        let (_, health_before) = get_http(&app, "/v1/solana/swap/health").await;
        assert_eq!(health_before["issuedAuthorizations"], 1);

        // Pending reconciliations contains our RECONCILIATION_REQUIRED record.
        let (p1_st, p1_json) = get_http(&app, "/v1/solana/swap/reconciliations/pending").await;
        assert_eq!(p1_st, StatusCode::OK);
        let pending_list = p1_json["pending"].as_array().unwrap();
        let entry = pending_list
            .iter()
            .find(|item| item["idempotencyKey"] == reconcile_idem)
            .expect("reconcile_idem must be in pending_reconciliations");
        assert_eq!(entry["phase"], "RECONCILIATION_REQUIRED");
        assert_eq!(entry["completed"], false);

        // Unfinalized reconciliation tick keeps record in pending_reconciliations.
        rpc_timeout_enabled.store(false, Ordering::SeqCst);
        let tick1 = reconcile_pending_once(&state).await.unwrap();
        assert_eq!(tick1.completed, 0);
        let (_, p2_json) = get_http(&app, "/v1/solana/swap/reconciliations/pending").await;
        assert!(
            p2_json["pending"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["idempotencyKey"] == reconcile_idem),
            "non-terminal reconciliation must keep row in pending_reconciliations"
        );

        // Finalized confirmation transitions to Committed and removes row from pending_reconciliations.
        rpc_finalized.store(true, Ordering::SeqCst);
        let tick2 = reconcile_pending_once(&state).await.unwrap();
        assert_eq!(tick2.completed, 1);
        let (_, p3_json) = get_http(&app, "/v1/solana/swap/reconciliations/pending").await;
        assert!(
            !p3_json["pending"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["idempotencyKey"] == reconcile_idem),
            "Committed settlement must leave pending_reconciliations"
        );

        state.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
