//! Governed HTTP gateway endpoints for `arkhe-runtime`.
//!
//! Enforces that every mutable execution submitted over HTTP traverses
//! [`arkhe_kernel::governed_execution::execute_governed_with_review`]:
//! active policy loaded from [`SqliteActivationStore`], re-verified against the
//! trust store and clock, evaluated by `ContainmentGate`, routed to mandatory
//! review when declared by policy, and attested by a signed `ExecutionReceipt`
//! included in an append-only `rbb::mmr` with a signed `MmrCheckpoint`.
//!
//! HTTP status codes distinguish governance outcomes without ambiguity:
//! - `200 OK`: `ALLOWED` (executed with signed receipt + MMR proof + checkpoint)
//!   or `ACTIVATED` (policy bundle activated).
//! - `409 CONFLICT`: `REVIEW_REQUIRED` (permitted by policy but awaiting an
//!   exact, signed, single-use [`ReviewApproval`]; zero external effects) or
//!   `CONCURRENCY_CONFLICT` during activation.
//! - `403 FORBIDDEN`: `DENIED` / `REJECTED` (policy expired, invalid signature,
//!   disallowed intent, invalid/mismatched/consumed approval; zero external
//!   effects, with auditable `Rejected` receipt in MMR for execution attempts).
//! - `400 BAD_REQUEST` / `401 UNAUTHORIZED` / `422 UNPROCESSABLE_ENTITY` / `503 SERVICE_UNAVAILABLE`.
//!
//! Single-node deployment note:
//! - Local SQLite WAL (`SqliteActivationStore` and `SqliteDispatchJournal`) serializes writes
//!   on one host and does not replace PostgreSQL for multi-replica scaling.
//! - `arkhe-barrier` and `arkhe-state` remain fail-closed; OS-level process/UID isolation is
//!   a deployment obligation.

use crate::http_error::{resolve_locale, HttpApiError};
use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope};
use arkhe_core::work::{RequestIdentity, WorkIntent, WorkIntentType};
use arkhe_core::{CanonicalEncode, Digest32};
use arkhe_governance::activation::ActivationError;
use arkhe_governance::policy_bundle::{SignaturePolicy, SignedPolicyBundle, TrustStore};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{
    finalize_governed_execution, parse_blake3_digest, prepare_governed_execution_with_review,
    ContestationError, ContestationRecord, CorrectionError, CorrectionRecord, ExecutionReceipt,
    GovernedOutcome, GovernedPreparationOutcome, MmrCheckpoint, MmrLeafKind, MmrLog,
    ReceiptOutcome, ResolutionError, ResolutionOutcome, ResolutionRecord, ReviewApproval,
};
use arkhe_l10n::Locale;
use arkhe_verify_core::rbb::mmr::Proof;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Default upper bound on concurrent `spawn_blocking` SQLite/broker tasks per governed gateway.
pub const DEFAULT_MAX_BLOCKING_CONCURRENCY: usize = 32;
pub const MAX_CONCURRENT_BLOCKING_TASKS: usize = DEFAULT_MAX_BLOCKING_CONCURRENCY;

/// Async capability effect callback executed strictly outside SQLite and broker mutex locks.
pub type AsyncEffectFn = dyn Fn(WorkIntent, Vec<u8>) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>
    + Send
    + Sync;

#[cfg(feature = "sqlite-dispatch")]
use arkhe_governance::authenticated::AuthenticatedResolver;
#[cfg(feature = "sqlite-dispatch")]
use arkhe_governance::DevPolicyResolver;
#[cfg(feature = "sqlite-dispatch")]
use arkhe_kernel::broker::{CapabilityBroker, Reservation};
#[cfg(feature = "sqlite-dispatch")]
use arkhe_kernel::broker_sqlite::{
    AuthenticatedOperator, GlobalKillSwitchState, ReconciledDispatch, ReconciliationVerdictKind,
    SqliteDispatchJournal,
};
#[cfg(feature = "sqlite-dispatch")]
use arkhe_kernel::governed_execution::EXECUTION_RECEIPT_SCHEMA;
#[cfg(feature = "sqlite-dispatch")]
use std::path::PathBuf;
#[cfg(feature = "sqlite-dispatch")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "sqlite-dispatch")]
pub type MountedCapabilityBroker = CapabilityBroker<
    AuthenticatedResolver<DevPolicyResolver>,
    SqliteDispatchJournal,
    crate::governed_executor::AllowlistedCapabilityExecutor,
>;

/// Summary returned by [`replay_pending_mirrors`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MirrorReplaySummary {
    pub attempted: usize,
    pub mirrored: usize,
    pub failed: usize,
}

/// Schema version for Ed25519-signed operator reconciliation verdicts.
pub const DISPATCH_RECONCILIATION_SCHEMA: &str = "arkhe.kernel.dispatch-reconciliation/1";

/// Terminal outcome declared by an authenticated operator after external verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReconciliationVerdictOutcome {
    Completed {
        external_reference: String,
        output_hex: String,
    },
    Failed {
        reason: String,
    },
}

/// Signed operator verdict closing an `UNCERTAIN` dispatch slot in `SqliteDispatchJournal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReconciliationVerdict {
    pub schema: String,
    pub caller: String,
    pub operation_hex: String,
    pub binding_hex: String,
    pub outcome: ReconciliationVerdictOutcome,
    pub reconciled_at: i64,
    pub operator_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for SignedReconciliationVerdict {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:DISPATCH:RECONCILIATION:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "caller": self.caller,
            "operation_hex": self.operation_hex,
            "binding_hex": self.binding_hex,
            "outcome": self.outcome,
            "reconciled_at": self.reconciled_at,
            "operator_key_id": self.operator_key_id,
        })
    }
}

impl SignedReconciliationVerdict {
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(&self, trust: &TrustStore) -> Result<(), String> {
        if self.schema != DISPATCH_RECONCILIATION_SCHEMA {
            return Err(format!(
                "unknown dispatch reconciliation schema {:?}",
                self.schema
            ));
        }
        if self.caller.trim().is_empty() {
            return Err("reconciliation caller is required".into());
        }
        if parse_hex32(&self.operation_hex).is_none() {
            return Err("operation_hex must be 64 hex characters".into());
        }
        if parse_hex32(&self.binding_hex).is_none() {
            return Err("binding_hex must be 64 hex characters".into());
        }
        match &self.outcome {
            ReconciliationVerdictOutcome::Completed {
                external_reference,
                output_hex,
            } => {
                if external_reference.trim().is_empty() {
                    return Err("external_reference is required for Completed verdict".into());
                }
                if hex::decode(output_hex).is_err() {
                    return Err("output_hex must be valid hex".into());
                }
            }
            ReconciliationVerdictOutcome::Failed { reason } => {
                if reason.trim().is_empty() {
                    return Err("reason is required for Failed verdict".into());
                }
            }
        }
        if trust.is_empty() {
            return Err("operator trust store is empty".into());
        }
        let sig_bytes: [u8; 64] = hex::decode(&self.signature_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| "malformed reconciliation signature".to_string())?;
        let key = trust
            .get(&self.operator_key_id)
            .ok_or_else(|| format!("unknown operator key {}", self.operator_key_id))?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| "invalid reconciliation signature".to_string())
    }
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let stripped = s.strip_prefix("blake3:").unwrap_or(s);
    hex::decode(stripped).ok()?.try_into().ok()
}

/// Convert a signed [`ExecutionReceipt`] into an append-only [`EvidenceEnvelope`]
/// keyed by its canonical MMR leaf hash so `/v1/evidence/{digest}` can serve it.
pub fn receipt_to_evidence_envelope(receipt: &ExecutionReceipt) -> EvidenceEnvelope {
    let record_hash = Digest32(receipt.leaf_hash());
    let subject = parse_blake3_digest(&receipt.intent_digest)
        .map(Digest32)
        .unwrap_or(record_hash);
    let policy_digest = receipt
        .active_candidate_digest
        .as_deref()
        .and_then(parse_blake3_digest)
        .map(Digest32);
    EvidenceEnvelope {
        record_hash,
        kind: "governed-execution-receipt".into(),
        subject,
        payload_digest: receipt.object_digest(),
        policy_digest,
        causal_parents: vec![],
    }
}

/// Convert a signed [`MmrCheckpoint`] into an append-only [`EvidenceEnvelope`]
/// linked causally to the triggering receipt when present.
pub fn checkpoint_to_evidence_envelope(
    checkpoint: &MmrCheckpoint,
    causal_receipt: Option<Digest32>,
) -> EvidenceEnvelope {
    let record_hash = checkpoint.object_digest();
    let subject = parse_hex32(&checkpoint.root_hex)
        .map(Digest32)
        .unwrap_or(record_hash);
    EvidenceEnvelope {
        record_hash,
        kind: "governed-mmr-checkpoint".into(),
        subject,
        payload_digest: record_hash,
        policy_digest: None,
        causal_parents: causal_receipt.into_iter().collect(),
    }
}

pub type EffectFn = dyn Fn(&WorkIntent, &[u8]) -> Result<Vec<u8>, String> + Send + Sync;
pub type ClockFn = dyn Fn() -> i64 + Send + Sync;

struct GovernedCore {
    store: SqliteActivationStore,
    mmr: MmrLog,
}

/// Counts of leaves currently recorded in the gateway's append-only MMR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmrCounts {
    pub activation_events: usize,
    pub executed_receipts: usize,
    pub review_required_receipts: usize,
    pub contested_blocked_receipts: usize,
    pub rejected_receipts: usize,
    pub contestation_records: usize,
    pub correction_records: usize,
    pub resolution_records: usize,
}

/// Shared state for the governed HTTP gateway.
pub struct GovernedGatewayState {
    core: Arc<Mutex<GovernedCore>>,
    blocking_semaphore: Arc<Semaphore>,
    pub token: String,
    /// Server-authenticated actor identity (`requested_by`); never caller-supplied.
    pub actor: String,
    pub policy_trust: TrustStore,
    pub reviewer_trust: TrustStore,
    pub contester_trust: TrustStore,
    pub corrector_trust: TrustStore,
    pub resolver_trust: TrustStore,
    pub operator_trust: TrustStore,
    pub operator_token: String,
    pub operator_id: String,
    pub receipt_key_id: String,
    pub receipt_signer: SigningKey,
    pub checkpoint_key_id: String,
    pub checkpoint_signer: SigningKey,
    pub clock: Arc<ClockFn>,
    pub effect: Arc<EffectFn>,
    pub async_effect: Option<Arc<AsyncEffectFn>>,
    pub evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
    #[cfg(feature = "sqlite-dispatch")]
    dispatch_broker: Option<Arc<Mutex<MountedCapabilityBroker>>>,
}

impl GovernedGatewayState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: SqliteActivationStore,
        token: impl Into<String>,
        actor: impl Into<String>,
        policy_trust: TrustStore,
        reviewer_trust: TrustStore,
        receipt_key_id: impl Into<String>,
        receipt_signer: SigningKey,
        checkpoint_key_id: impl Into<String>,
        checkpoint_signer: SigningKey,
        clock: Arc<ClockFn>,
        effect: Arc<EffectFn>,
    ) -> Self {
        let token = token.into();
        let actor = actor.into();
        let operator_token = token.clone();
        let operator_id = format!("operator:{actor}");
        Self {
            core: Arc::new(Mutex::new(GovernedCore {
                store,
                mmr: MmrLog::new(),
            })),
            blocking_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_BLOCKING_CONCURRENCY)),
            token,
            actor,
            policy_trust,
            reviewer_trust,
            contester_trust: TrustStore::new(),
            corrector_trust: TrustStore::new(),
            resolver_trust: TrustStore::new(),
            operator_trust: TrustStore::new(),
            operator_token,
            operator_id,
            receipt_key_id: receipt_key_id.into(),
            receipt_signer,
            checkpoint_key_id: checkpoint_key_id.into(),
            checkpoint_signer,
            clock,
            effect,
            async_effect: None,
            evidence_mirror: None,
            #[cfg(feature = "sqlite-dispatch")]
            dispatch_broker: None,
        }
    }

    /// Attach a native async capability effect (e.g., `AllowlistedCapabilityExecutor::execute_with_agi_metrics_async`)
    /// that is awaited directly on the Tokio runtime outside all SQLite and broker locks.
    pub fn with_async_effect(mut self, effect: Arc<AsyncEffectFn>) -> Self {
        self.async_effect = Some(effect);
        self
    }

    /// Override the maximum number of concurrent `spawn_blocking` tasks permitted for SQLite/broker I/O.
    pub fn with_max_blocking_concurrency(mut self, max: usize) -> Self {
        self.blocking_semaphore = Arc::new(Semaphore::new(max.max(1)));
        self
    }

    /// Configure the trust store of authorized contestation signers.
    pub fn with_contester_trust(mut self, trust: TrustStore) -> Self {
        self.contester_trust = trust;
        self
    }

    /// Configure the trust store of authorized superseding correction signers.
    pub fn with_corrector_trust(mut self, trust: TrustStore) -> Self {
        self.corrector_trust = trust;
        self
    }

    /// Configure the trust store of authorized dispute resolution signers.
    pub fn with_resolver_trust(mut self, trust: TrustStore) -> Self {
        self.resolver_trust = trust;
        self
    }

    /// Configure the trust store of authorized operator reconciliation signers.
    pub fn with_operator_trust(mut self, trust: TrustStore) -> Self {
        self.operator_trust = trust;
        self
    }

    /// Configure dedicated operator bearer token and server-verified operator identity.
    pub fn with_operator_credentials(
        mut self,
        operator_token: impl Into<String>,
        operator_id: impl Into<String>,
    ) -> Self {
        self.operator_token = operator_token.into();
        self.operator_id = operator_id.into();
        self
    }

    /// Attach an append-only [`EvidenceCommitter`] (e.g., `PgWormGraph`) to mirror signed
    /// receipts, checkpoints, and reconciliation records asynchronously.
    pub fn with_evidence_mirror(mut self, mirror: Arc<dyn EvidenceCommitter>) -> Self {
        self.evidence_mirror = Some(mirror);
        self
    }

    /// Attach a fail-closed [`MountedCapabilityBroker`] opened via `authenticated_dispatch::open`
    /// (`SqliteDispatchJournal::open_halted`) to enforce global kill-switch gating, durable
    /// `UNCERTAIN` reservations, and operator reconciliation.
    #[cfg(feature = "sqlite-dispatch")]
    pub fn with_dispatch_broker(mut self, broker: MountedCapabilityBroker) -> Self {
        self.dispatch_broker = Some(Arc::new(Mutex::new(broker)));
        self
    }

    /// Query whether the attached SQLite dispatch kill switch is currently engaged (fail-closed).
    #[cfg(feature = "sqlite-dispatch")]
    pub fn is_kill_switch_engaged(&self) -> Result<bool, String> {
        let Some(broker) = &self.dispatch_broker else {
            return Ok(false);
        };
        let guard = broker
            .lock()
            .map_err(|_| "dispatch broker lock poisoned".to_string())?;
        Ok(guard.global_kill_switch_state()?.engaged)
    }

    /// Count signed receipt/checkpoint envelopes still pending mirror delivery to `PgWormGraph`.
    pub fn pending_mirror_count(&self) -> Result<usize, String> {
        let core = self
            .core
            .lock()
            .map_err(|_| "governed core lock poisoned".to_string())?;
        core.store.pending_mirror_count()
    }

    /// Snapshot counts of MMR leaves by kind (for audits and integration tests).
    pub fn mmr_counts(&self) -> MmrCounts {
        let core = self.core.lock().expect("governed core lock");
        MmrCounts {
            activation_events: core.mmr.count_kind(MmrLeafKind::ActivationEvent),
            executed_receipts: core.mmr.count_kind(MmrLeafKind::ExecutionReceiptExecuted),
            review_required_receipts: core
                .mmr
                .count_kind(MmrLeafKind::ExecutionReceiptReviewRequired),
            contested_blocked_receipts: core
                .mmr
                .count_kind(MmrLeafKind::ExecutionReceiptContestedBlocked),
            rejected_receipts: core.mmr.count_kind(MmrLeafKind::ExecutionReceiptRejected),
            contestation_records: core.mmr.count_kind(MmrLeafKind::ContestationRecord),
            correction_records: core.mmr.count_kind(MmrLeafKind::CorrectionRecord),
            resolution_records: core.mmr.count_kind(MmrLeafKind::ResolutionRecord),
        }
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a receipt.
    pub fn receipt_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let core = self.core.lock().expect("governed core lock");
        core.mmr
            .receipt_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a contestation.
    pub fn contestation_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let core = self.core.lock().expect("governed core lock");
        core.mmr
            .contestation_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a correction.
    pub fn correction_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let core = self.core.lock().expect("governed core lock");
        core.mmr
            .correction_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a resolution.
    pub fn resolution_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let core = self.core.lock().expect("governed core lock");
        core.mmr
            .resolution_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Generate an MMR inclusion proof for any existing leaf against the current frontier.
    pub fn prove_leaf(&self, leaf_index: u64) -> Result<Proof, String> {
        let core = self.core.lock().expect("governed core lock");
        core.mmr.prove(leaf_index)
    }

    /// Check whether a single-use review approval nonce has been consumed in SQLite WAL.
    pub fn is_review_approval_consumed(&self, approval_id: &str) -> Result<bool, String> {
        let core = self.core.lock().expect("governed core lock");
        core.store.is_review_approval_consumed(approval_id)
    }

    /// Snapshot the current MMR `(root, leaf_count)`.
    pub fn mmr_root_and_count(&self) -> Result<([u8; 32], u64), String> {
        let core = self.core.lock().expect("governed core lock");
        Ok((core.mmr.root()?, core.mmr.leaf_count()))
    }
}

/// Build the Axum router for the governed policy activation, execution, contestation,
/// superseding correction, dispute resolution, and (when `sqlite-dispatch` is enabled)
/// authenticated operator kill-switch and reconciliation routes.
pub fn router(state: Arc<GovernedGatewayState>) -> Router {
    let base = Router::new()
        .route("/v1/policies/activate", post(activate_policy))
        .route("/v1/governed/execute", post(governed_execute))
        .route("/v1/governed/contest", post(governed_contest))
        .route("/v1/governed/correct", post(governed_correct))
        .route("/v1/governed/resolve", post(governed_resolve))
        .route("/v1/governed/checkpoint", get(governed_checkpoint));

    #[cfg(feature = "sqlite-dispatch")]
    let base = base
        .route("/v1/governed/admin/kill-switch", get(admin_kill_switch_get))
        .route(
            "/v1/governed/admin/kill-switch/disengage",
            post(admin_kill_switch_disengage),
        )
        .route(
            "/v1/governed/admin/kill-switch/engage",
            post(admin_kill_switch_engage),
        )
        .route(
            "/v1/governed/admin/reconciliations/uncertain",
            get(admin_list_uncertain),
        )
        .route(
            "/v1/governed/admin/reconciliations/resolve",
            post(admin_reconcile_uncertain),
        );

    arkhe_observability::instrument_router_at(
        base.with_state(state),
        "/v1/governed/metrics",
        "arkhe-governed-gateway",
        None,
    )
}

/// Replay any locally retained SQLite receipt/checkpoint mirror envelopes into the
/// configured [`EvidenceCommitter`] (`PgWormGraph`) in strict FIFO order without
/// ever re-executing external effects.
pub async fn replay_pending_mirrors(
    state: &GovernedGatewayState,
) -> Result<MirrorReplaySummary, String> {
    let Some(mirror) = &state.evidence_mirror else {
        return Ok(MirrorReplaySummary::default());
    };
    let pending = {
        let _permit = state
            .blocking_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "governed blocking semaphore closed".to_string())?;
        let core_arc = Arc::clone(&state.core);
        tokio::task::spawn_blocking(move || {
            let core = core_arc
                .lock()
                .map_err(|_| "governed core lock poisoned".to_string())?;
            core.store.list_pending_mirror_envelopes(64)
        })
        .await
        .map_err(|e| format!("mirror list blocking task failed: {e}"))??
    };

    let mut summary = MirrorReplaySummary::default();
    for item in pending {
        summary.attempted += 1;
        let envelope: EvidenceEnvelope = serde_json::from_str(&item.envelope_json)
            .map_err(|e| format!("corrupted queued mirror envelope: {e}"))?;
        match mirror.append_verified(envelope).await {
            Ok(_) => {
                let now = (state.clock)();
                let seq = item.seq;
                let _permit = state
                    .blocking_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| "governed blocking semaphore closed".to_string())?;
                let core_arc = Arc::clone(&state.core);
                tokio::task::spawn_blocking(move || {
                    let mut core = core_arc
                        .lock()
                        .map_err(|_| "governed core lock poisoned".to_string())?;
                    core.store.mark_mirror_envelope_mirrored(seq, now)
                })
                .await
                .map_err(|e| format!("mirror mark blocking task failed: {e}"))??;
                summary.mirrored += 1;
            }
            Err(err) => {
                let seq = item.seq;
                let err_msg = err;
                let _permit = state
                    .blocking_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| "governed blocking semaphore closed".to_string())?;
                let core_arc = Arc::clone(&state.core);
                tokio::task::spawn_blocking(move || {
                    let mut core = core_arc
                        .lock()
                        .map_err(|_| "governed core lock poisoned".to_string())?;
                    core.store.record_mirror_envelope_error(seq, &err_msg)
                })
                .await
                .map_err(|e| format!("mirror error blocking task failed: {e}"))??;
                summary.failed += 1;
                // Stop on first failure to preserve FIFO causal-parent ordering.
                break;
            }
        }
    }
    Ok(summary)
}

/// Spawn a background worker that periodically replays any failed `PgWormGraph`
/// mirror writes retained in local SQLite WAL without re-executing external effects.
pub fn spawn_mirror_replay_worker(state: Arc<GovernedGatewayState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let _ = replay_pending_mirrors(&state).await;
        }
    })
}

fn enqueue_receipt_and_checkpoint_for_mirror(
    store: &mut SqliteActivationStore,
    receipt: &ExecutionReceipt,
    checkpoint: &MmrCheckpoint,
    now: i64,
) -> Result<(), String> {
    let receipt_env = receipt_to_evidence_envelope(receipt);
    let receipt_env_json =
        serde_json::to_string(&receipt_env).map_err(|e| format!("serialize receipt env: {e}"))?;
    let receipt_payload_json =
        serde_json::to_string(receipt).map_err(|e| format!("serialize receipt: {e}"))?;
    store.enqueue_mirror_envelope(
        &receipt_env.record_hash.0,
        &receipt_env.kind,
        &receipt_env_json,
        &receipt_payload_json,
        now,
    )?;

    let cp_env = checkpoint_to_evidence_envelope(checkpoint, Some(receipt_env.record_hash));
    let cp_env_json =
        serde_json::to_string(&cp_env).map_err(|e| format!("serialize checkpoint env: {e}"))?;
    let cp_payload_json =
        serde_json::to_string(checkpoint).map_err(|e| format!("serialize checkpoint: {e}"))?;
    store.enqueue_mirror_envelope(
        &cp_env.record_hash.0,
        &cp_env.kind,
        &cp_env_json,
        &cp_payload_json,
        now,
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveReceiptRequest {
    pub resolution: ResolutionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveReceiptResponse {
    pub decision: String,
    pub outcome: ResolutionOutcome,
    pub resolution_leaf_index: u64,
    pub contestation_leaf_index: u64,
    pub original_receipt_leaf_index: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_leaf_index: Option<u64>,
    pub original_receipt_bytes_hex: String,
    pub contestation_bytes_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_bytes_hex: Option<String>,
    pub original_receipt_proof: Proof,
    pub contestation_proof: Proof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_proof: Option<Proof>,
    pub resolution: ResolutionRecord,
    pub resolution_proof: Proof,
    pub checkpoint: MmrCheckpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectReceiptRequest {
    pub correction: CorrectionRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrectReceiptResponse {
    pub decision: String,
    pub correction_leaf_index: u64,
    pub contestation_leaf_index: u64,
    pub original_receipt_leaf_index: u64,
    pub original_receipt_bytes_hex: String,
    pub contestation_bytes_hex: String,
    pub original_receipt_proof: Proof,
    pub contestation_proof: Proof,
    pub correction: CorrectionRecord,
    pub correction_proof: Proof,
    pub checkpoint: MmrCheckpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContestReceiptRequest {
    pub contestation: ContestationRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContestReceiptResponse {
    pub decision: String,
    pub contestation_leaf_index: u64,
    pub original_receipt_leaf_index: u64,
    pub original_receipt_bytes_hex: String,
    pub original_receipt_digest: String,
    pub original_receipt_proof: Proof,
    pub contestation: ContestationRecord,
    pub contestation_proof: Proof,
    pub checkpoint: MmrCheckpoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivatePolicyRequest {
    pub bundle: SignedPolicyBundle,
    pub candidate_bytes_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedExecuteRequest {
    pub policy_id: String,
    pub intent_type: WorkIntentType,
    /// 64 lowercase hex characters identifying the target object.
    pub target_hex: String,
    pub request_key: String,
    pub claimed_created_at: i64,
    pub action_input_hex: String,
    /// Authenticated causal dependencies (e.g., prior receipt digests as `blake3:<64hex>`
    /// or bare 64-hex) hashed into `WorkIntent::context_refs` and bound into any `ReviewApproval`.
    #[serde(default)]
    pub context_refs_hex: Vec<String>,
    #[serde(default)]
    pub approval: Option<ReviewApproval>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernedExecuteResponse {
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_event_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contested_receipt_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contestation_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_hex: Option<String>,
    pub receipt: ExecutionReceipt,
    pub receipt_proof: Proof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_leaf_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation_proof: Option<Proof>,
    pub checkpoint: MmrCheckpoint,
}

fn governed_error(
    status: StatusCode,
    locale: Locale,
    code: &'static str,
    key: &str,
) -> HttpApiError {
    HttpApiError::new(status, locale, code, key)
}

fn governed_decision_error(
    status: StatusCode,
    locale: Locale,
    decision: &'static str,
    code: &'static str,
    key: &str,
) -> HttpApiError {
    let err = HttpApiError::new(status, locale, code, key);
    let reason = err.message.clone();
    err.with_decision(decision)
        .with_field("reason", Value::String(reason))
}

fn authenticate(
    headers: &HeaderMap,
    state: &GovernedGatewayState,
    locale: Locale,
) -> Result<(), HttpApiError> {
    let expected = format!("Bearer {}", state.token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return Err(governed_error(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

async fn run_blocking<T, F>(
    state: &Arc<GovernedGatewayState>,
    locale: Locale,
    f: F,
) -> Result<T, HttpApiError>
where
    T: Send + 'static,
    F: FnOnce(Arc<GovernedGatewayState>) -> Result<T, HttpApiError> + Send + 'static,
{
    let _permit = state
        .blocking_semaphore
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
    let state_clone = Arc::clone(state);
    tokio::task::spawn_blocking(move || f(state_clone))
        .await
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?
}

fn build_outcome_response(
    core: &mut GovernedCore,
    state: &GovernedGatewayState,
    outcome: GovernedOutcome,
    now: i64,
    locale: Locale,
) -> Result<(StatusCode, GovernedExecuteResponse), HttpApiError> {
    let receipt_proof = core.mmr.prove(outcome.receipt_leaf_index).map_err(|_| {
        governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "MMR_PROVE_FAILED",
            "http.error.MMR_PROVE_FAILED",
        )
    })?;

    let (activation_leaf_hex, activation_proof) = match outcome.activation_leaf_index {
        Some(idx) => {
            let leaf = core
                .mmr
                .entries()
                .get(usize::try_from(idx).unwrap_or(usize::MAX))
                .map(|e| hex::encode(e.record));
            let proof = core.mmr.prove(idx).ok();
            (leaf, proof)
        }
        None => (None, None),
    };

    let checkpoint = core
        .mmr
        .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_CHECKPOINT_FAILED",
                "http.error.MMR_CHECKPOINT_FAILED",
            )
        })?;

    // Retain signed receipt & checkpoint durably in local SQLite WAL before async PgWormGraph mirror.
    enqueue_receipt_and_checkpoint_for_mirror(&mut core.store, &outcome.receipt, &checkpoint, now)
        .map_err(|_| {
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )
        })?;

    let mut reason = None;
    let mut action_digest = None;
    let mut policy_digest = None;
    let mut activation_event_digest = None;
    let mut contested_receipt_digest = None;
    let mut contestation_digest = None;

    let (status, decision) = match &outcome.receipt.outcome {
        ReceiptOutcome::Executed { .. } => (StatusCode::OK, "ALLOWED"),
        ReceiptOutcome::ReviewRequired {
            action_digest: ad,
            policy_digest: pd,
            activation_event_digest: aed,
            reason: r,
        } => {
            reason = Some(r.clone());
            action_digest = Some(ad.clone());
            policy_digest = Some(pd.clone());
            activation_event_digest = Some(aed.clone());
            (StatusCode::CONFLICT, "REVIEW_REQUIRED")
        }
        ReceiptOutcome::ContestedBlocked {
            contested_receipt_digest: crd,
            contestation_digest: cd,
            reason: r,
        } => {
            reason = Some(r.clone());
            contested_receipt_digest = Some(crd.clone());
            contestation_digest = Some(cd.clone());
            (StatusCode::CONFLICT, "CONTESTATION_ACTIVE")
        }
        ReceiptOutcome::Rejected { reason: r } => {
            reason = Some(r.clone());
            (StatusCode::FORBIDDEN, "DENIED")
        }
    };

    Ok((
        status,
        GovernedExecuteResponse {
            decision: decision.into(),
            reason,
            action_digest,
            policy_digest,
            activation_event_digest,
            contested_receipt_digest,
            contestation_digest,
            output_hex: outcome.output.map(hex::encode),
            receipt: outcome.receipt,
            receipt_proof,
            activation_leaf_hex,
            activation_proof,
            checkpoint,
        },
    ))
}

async fn activate_policy(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ActivatePolicyRequest>,
) -> Result<(StatusCode, Json<Value>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;

    let candidate_bytes = hex::decode(&req.candidate_bytes_hex).map_err(|_| {
        governed_error(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_CANDIDATE_BYTES_HEX",
            "http.error.INVALID_CANDIDATE_BYTES_HEX",
        )
    })?;

    let now = (state.clock)();
    let bundle = req.bundle;
    let body = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;

        match core.store.activate_bundle(
            &bundle,
            &candidate_bytes,
            &state.policy_trust,
            SignaturePolicy::Required,
            now,
        ) {
            Ok(activated) => {
                let core_ref = &mut *core;
                let store = &mut core_ref.store;
                let mmr = &mut core_ref.mmr;
                store
                    .reconcile_outbox(|rec| mmr.project_outbox_record(rec).map(|_| ()))
                    .map_err(|_| {
                        governed_decision_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "STORAGE_ERROR",
                            "STORAGE_ERROR",
                            "http.error.STORAGE_ERROR",
                        )
                    })?;

                let event_digest = format!("blake3:{}", activated.event.object_digest().to_hex());
                Ok(json!({
                    "decision": "ACTIVATED",
                    "policy_id": activated.active.policy_id,
                    "version": activated.active.version,
                    "candidate_digest": activated.active.candidate_digest,
                    "event_digest": event_digest,
                }))
            }
            Err(ActivationError::ConcurrencyConflict { .. }) => Err(governed_decision_error(
                StatusCode::CONFLICT,
                locale,
                "CONCURRENCY_CONFLICT",
                "POLICY_CONCURRENCY_CONFLICT",
                "http.error.POLICY_CONCURRENCY_CONFLICT",
            )),
            Err(ActivationError::Storage(_)) => Err(governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )),
            Err(_) => Err(governed_decision_error(
                StatusCode::FORBIDDEN,
                locale,
                "REJECTED",
                "POLICY_ACTIVATION_REJECTED",
                "http.error.POLICY_ACTIVATION_REJECTED",
            )),
        }
    })
    .await?;

    Ok((StatusCode::OK, Json(body)))
}

async fn governed_execute(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<GovernedExecuteRequest>,
) -> Result<(StatusCode, Json<GovernedExecuteResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;

    let target_bytes: [u8; 32] = hex::decode(&req.target_hex)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| {
            governed_error(
                StatusCode::BAD_REQUEST,
                locale,
                "INVALID_TARGET_HEX",
                "http.error.INVALID_TARGET_HEX",
            )
        })?;
    let action_input = hex::decode(&req.action_input_hex).map_err(|_| {
        governed_error(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_ACTION_INPUT_HEX",
            "http.error.INVALID_ACTION_INPUT_HEX",
        )
    })?;

    let mut context_refs = Vec::with_capacity(req.context_refs_hex.len());
    for raw in &req.context_refs_hex {
        let stripped = raw.strip_prefix("blake3:").unwrap_or(raw.as_str());
        let bytes: [u8; 32] = hex::decode(stripped)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                governed_error(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "INVALID_CONTEXT_REFS_HEX",
                    "http.error.INVALID_CONTEXT_REFS_HEX",
                )
            })?;
        context_refs.push(Digest32(bytes));
    }

    let now = (state.clock)();
    let intent = WorkIntent {
        requested_by: state.actor.clone(),
        intent_type: req.intent_type,
        target: Digest32(target_bytes),
        parameters_digest: Digest32::blake3(b"AKG:HTTP:PARAMS:v1\0", &action_input),
        context: vec![],
        context_refs,
        request_identity: RequestIdentity::new(req.request_key.as_bytes()),
        claimed_created_at: req.claimed_created_at,
    };

    // Fail-closed global kill-switch check before consuming approvals or executing effects.
    #[cfg(feature = "sqlite-dispatch")]
    if state.dispatch_broker.is_some() {
        let policy_id_for_ks = req.policy_id.clone();
        let intent_for_ks = intent.clone();
        let ks_halted = run_blocking(&state, locale, move |state| {
            let Some(broker) = &state.dispatch_broker else {
                return Ok(None);
            };
            let ks_check = {
                let guard = broker.lock().map_err(|_| {
                    governed_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "DISPATCH_BROKER_LOCK_POISONED",
                        "http.error.DISPATCH_BROKER_LOCK_POISONED",
                    )
                })?;
                guard.check_global_kill_switch()
            };
            let Err(ks_reason) = ks_check else {
                return Ok(None);
            };
            let mut core = state.core.lock().map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "GOVERNED_STORE_LOCK_POISONED",
                    "http.error.GOVERNED_STORE_LOCK_POISONED",
                )
            })?;
            let mut receipt = ExecutionReceipt {
                schema: EXECUTION_RECEIPT_SCHEMA.into(),
                policy_id: policy_id_for_ks,
                policy_version: None,
                policy_bundle_digest: None,
                active_candidate_digest: None,
                activation_event_digest: None,
                intent_digest: format!("blake3:{}", intent_for_ks.digest().to_hex()),
                action_input_digest: format!("blake3:{}", intent_for_ks.parameters_digest.to_hex()),
                outcome: ReceiptOutcome::Rejected {
                    reason: ks_reason.clone(),
                },
                executed_at: now,
                signer_key_id: state.receipt_key_id.clone(),
                signature_hex: String::new(),
            };
            receipt.sign(&state.receipt_signer);
            let leaf_idx = core
                .mmr
                .append_receipt_with_target(
                    &receipt,
                    MmrLeafKind::ExecutionReceiptRejected,
                    Some(intent_for_ks.target),
                )
                .map_err(|_| {
                    governed_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "MMR_APPEND_FAILED",
                        "http.error.MMR_APPEND_FAILED",
                    )
                })?;
            let receipt_proof = core.mmr.prove(leaf_idx).map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MMR_PROVE_FAILED",
                    "http.error.MMR_PROVE_FAILED",
                )
            })?;
            let checkpoint = core
                .mmr
                .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
                .map_err(|_| {
                    governed_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "MMR_CHECKPOINT_FAILED",
                        "http.error.MMR_CHECKPOINT_FAILED",
                    )
                })?;
            let _ = enqueue_receipt_and_checkpoint_for_mirror(
                &mut core.store,
                &receipt,
                &checkpoint,
                now,
            );
            Ok(Some((ks_reason, receipt, receipt_proof, checkpoint)))
        })
        .await?;

        if let Some((ks_reason, receipt, receipt_proof, checkpoint)) = ks_halted {
            let _ = replay_pending_mirrors(&state).await;
            return Ok((
                StatusCode::FORBIDDEN,
                Json(GovernedExecuteResponse {
                    decision: "HALTED".into(),
                    reason: Some(ks_reason),
                    action_digest: None,
                    policy_digest: None,
                    activation_event_digest: None,
                    contested_receipt_digest: None,
                    contestation_digest: None,
                    output_hex: None,
                    receipt,
                    receipt_proof,
                    activation_leaf_hex: None,
                    activation_proof: None,
                    checkpoint,
                }),
            ));
        }
    }

    // Phase 1 (under short core.lock() inside spawn_blocking): policy verification,
    // containment gate authorization, contestation check, and single-use review consumption.
    let policy_id = req.policy_id.clone();
    let intent_p1 = intent.clone();
    let action_input_p1 = action_input.clone();
    let approval_p1 = req.approval.clone();
    enum Phase1Step {
        Early(StatusCode, Box<GovernedExecuteResponse>),
        Ready(arkhe_kernel::governed_execution::PreparedGovernedExecution),
    }
    let phase1 = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
        let core_ref = &mut *core;
        let prep = prepare_governed_execution_with_review(
            &mut core_ref.store,
            &mut core_ref.mmr,
            &policy_id,
            &intent_p1,
            &action_input_p1,
            approval_p1.as_ref(),
            &state.policy_trust,
            &state.reviewer_trust,
            &state.receipt_key_id,
            &state.receipt_signer,
            now,
        )
        .map_err(|_| {
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )
        })?;
        match prep {
            GovernedPreparationOutcome::EarlyOutcome(outcome) => {
                let (status, resp) =
                    build_outcome_response(core_ref, &state, outcome, now, locale)?;
                Ok(Phase1Step::Early(status, Box::new(resp)))
            }
            GovernedPreparationOutcome::ReadyToExecute(prepared) => Ok(Phase1Step::Ready(prepared)),
        }
    })
    .await?;

    let prepared = match phase1 {
        Phase1Step::Early(status, body) => {
            let _ = replay_pending_mirrors(&state).await;
            return Ok((status, Json(*body)));
        }
        Phase1Step::Ready(p) => p,
    };

    // Optional broker reservation + external capability effect strictly OUTSIDE core.lock()
    // and broker.lock().
    let output: Vec<u8> = {
        #[cfg(feature = "sqlite-dispatch")]
        let broker_reserved: Option<(Digest32, Digest32, String, Option<Vec<u8>>)> =
            if state.dispatch_broker.is_some() {
                let mut binding_bytes = Vec::with_capacity(64);
                binding_bytes.extend_from_slice(&intent.digest().0);
                binding_bytes.extend_from_slice(&intent.parameters_digest.0);
                let binding =
                    Digest32::blake3(b"AKG:GOVERNED:DISPATCH:BINDING:v1\0", &binding_bytes);
                let op_id = intent.operation_id();
                let op_hex = op_id.to_hex();
                let caller = intent.requested_by.clone();
                let op_hex_for_err = op_hex.clone();

                let replay_opt = run_blocking(&state, locale, move |state| {
                    let Some(broker) = &state.dispatch_broker else {
                        return Ok(None);
                    };
                    let mut guard = broker.lock().map_err(|_| {
                        governed_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "DISPATCH_BROKER_LOCK_POISONED",
                            "http.error.DISPATCH_BROKER_LOCK_POISONED",
                        )
                    })?;
                    match guard.reserve_dispatch(&caller, op_id, binding) {
                        Ok(Reservation::Replay(receipt)) => Ok(Some(receipt)),
                        Ok(Reservation::Acquired) => Ok(None),
                        Ok(Reservation::Uncertain) => Err(governed_decision_error(
                            StatusCode::CONFLICT,
                            locale,
                            "UNCERTAIN",
                            "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                        )
                        .with_field("operation_id", Value::String(op_hex_for_err))),
                        Err(_) => Err(governed_decision_error(
                            StatusCode::CONFLICT,
                            locale,
                            "DISPATCH_CONFLICT",
                            "DISPATCH_CONFLICT",
                            "http.error.DISPATCH_CONFLICT",
                        )),
                    }
                })
                .await?;
                Some((op_id, binding, op_hex, replay_opt))
            } else {
                None
            };

        #[cfg(feature = "sqlite-dispatch")]
        if let Some((op_id, binding, op_hex, replay_opt)) = broker_reserved {
            if let Some(replayed_output) = replay_opt {
                replayed_output
            } else {
                // External effect runs strictly OUTSIDE any SQLite or broker lock.
                let effect_res = if let Some(async_effect) = &state.async_effect {
                    (async_effect)(intent.clone(), action_input.clone()).await
                } else {
                    let intent_eff = intent.clone();
                    let input_eff = action_input.clone();
                    let _permit = state
                        .blocking_semaphore
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| {
                            governed_decision_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                locale,
                                "UNCERTAIN",
                                "DISPATCH_EXTERNAL_UNCERTAIN",
                                "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                            )
                            .with_field("operation_id", Value::String(op_hex.clone()))
                        })?;
                    let effect = Arc::clone(&state.effect);
                    tokio::task::spawn_blocking(move || (effect)(&intent_eff, &input_eff))
                        .await
                        .map_err(|e| format!("effect task panicked: {e}"))
                        .and_then(|r| r)
                };

                let out = match effect_res {
                    Ok(out) => out,
                    Err(_) => {
                        // Intentionally leave slot UNCERTAIN across restarts for operator reconciliation.
                        return Err(governed_decision_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "UNCERTAIN",
                            "DISPATCH_EXTERNAL_UNCERTAIN",
                            "http.error.DISPATCH_EXTERNAL_UNCERTAIN",
                        )
                        .with_field("operation_id", Value::String(op_hex)));
                    }
                };

                let caller = intent.requested_by.clone();
                let out_for_broker = out.clone();
                run_blocking(&state, locale, move |state| {
                    let Some(broker) = &state.dispatch_broker else {
                        return Ok(());
                    };
                    let mut guard = broker.lock().map_err(|_| {
                        governed_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "DISPATCH_BROKER_LOCK_POISONED",
                            "http.error.DISPATCH_BROKER_LOCK_POISONED",
                        )
                    })?;
                    guard
                        .complete_dispatch(&caller, op_id, binding, &out_for_broker)
                        .map_err(|_| {
                            governed_decision_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                locale,
                                "STORAGE_ERROR",
                                "STORAGE_ERROR",
                                "http.error.STORAGE_ERROR",
                            )
                        })?;
                    Ok(())
                })
                .await?;
                out
            }
        } else {
            let effect_res = if let Some(async_effect) = &state.async_effect {
                (async_effect)(intent.clone(), action_input.clone()).await
            } else {
                let intent_eff = intent.clone();
                let input_eff = action_input.clone();
                let _permit = state
                    .blocking_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        governed_decision_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "STORAGE_ERROR",
                            "STORAGE_ERROR",
                            "http.error.STORAGE_ERROR",
                        )
                    })?;
                let effect = Arc::clone(&state.effect);
                tokio::task::spawn_blocking(move || (effect)(&intent_eff, &input_eff))
                    .await
                    .map_err(|e| format!("effect task panicked: {e}"))
                    .and_then(|r| r)
            };
            effect_res.map_err(|_| {
                governed_decision_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "STORAGE_ERROR",
                    "STORAGE_ERROR",
                    "http.error.STORAGE_ERROR",
                )
            })?
        }

        #[cfg(not(feature = "sqlite-dispatch"))]
        {
            let effect_res = if let Some(async_effect) = &state.async_effect {
                (async_effect)(intent.clone(), action_input.clone()).await
            } else {
                let intent_eff = intent.clone();
                let input_eff = action_input.clone();
                let _permit = state
                    .blocking_semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| {
                        governed_decision_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "STORAGE_ERROR",
                            "STORAGE_ERROR",
                            "http.error.STORAGE_ERROR",
                        )
                    })?;
                let effect = Arc::clone(&state.effect);
                tokio::task::spawn_blocking(move || (effect)(&intent_eff, &input_eff))
                    .await
                    .map_err(|e| format!("effect task panicked: {e}"))
                    .and_then(|r| r)
            };
            effect_res.map_err(|_| {
                governed_decision_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "STORAGE_ERROR",
                    "STORAGE_ERROR",
                    "http.error.STORAGE_ERROR",
                )
            })?
        }
    };

    // Phase 2 (under short core.lock() inside spawn_blocking): sign receipt, append to MMR,
    // compute inclusion proof + checkpoint, and enqueue into SQLite mirror outbox.
    let (status, body) = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
        let core_ref = &mut *core;
        let outcome = finalize_governed_execution(
            &mut core_ref.mmr,
            prepared,
            output,
            &state.receipt_key_id,
            &state.receipt_signer,
        )
        .map_err(|_| {
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )
        })?;
        build_outcome_response(core_ref, &state, outcome, now, locale)
    })
    .await?;

    // Attempt immediate mirror write; on PgWormGraph failure the receipt remains safely
    // queued in local SQLite WAL and will be replayed asynchronously without re-executing.
    let _ = replay_pending_mirrors(&state).await;

    Ok((status, Json(body)))
}

async fn governed_contest(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ContestReceiptRequest>,
) -> Result<(StatusCode, Json<ContestReceiptResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();

    let body = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;

        let contestation_leaf_index = core
            .mmr
            .admit_contestation(&req.contestation, &state.contester_trust)
            .map_err(|err| match err {
                ContestationError::ReceiptNotFound => governed_decision_error(
                    StatusCode::NOT_FOUND,
                    locale,
                    "REJECTED",
                    "RECEIPT_NOT_FOUND",
                    "http.error.RECEIPT_NOT_FOUND",
                ),
                ContestationError::PolicyDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "POLICY_DIGEST_MISMATCH",
                    "http.error.POLICY_DIGEST_MISMATCH",
                ),
                ContestationError::ActivationEventDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "ACTIVATION_EVENT_DIGEST_MISMATCH",
                    "http.error.ACTIVATION_EVENT_DIGEST_MISMATCH",
                ),
                ContestationError::InvalidRecord(_) => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_CONTESTATION_RECORD",
                    "http.error.INVALID_CONTESTATION_RECORD",
                ),
                ContestationError::Storage(_) => governed_decision_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "STORAGE_ERROR",
                    "STORAGE_ERROR",
                    "http.error.STORAGE_ERROR",
                ),
            })?;

        let orig_leaf_bytes =
            parse_blake3_digest(&req.contestation.receipt_digest).ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MALFORMED_ADMITTED_DIGEST",
                    "http.error.MALFORMED_ADMITTED_DIGEST",
                )
            })?;
        let (original_receipt_leaf_index, orig_bytes) = core
            .mmr
            .receipt_evidence(&orig_leaf_bytes)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "ADMITTED_RECORD_MISSING",
                    "http.error.ADMITTED_RECORD_MISSING",
                )
            })?;

        let original_receipt_proof = core.mmr.prove(original_receipt_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let contestation_proof = core.mmr.prove(contestation_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let checkpoint = core
            .mmr
            .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
            .map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MMR_CHECKPOINT_FAILED",
                    "http.error.MMR_CHECKPOINT_FAILED",
                )
            })?;

        Ok(ContestReceiptResponse {
            decision: "CONTESTED".into(),
            contestation_leaf_index,
            original_receipt_leaf_index,
            original_receipt_bytes_hex: hex::encode(orig_bytes),
            original_receipt_digest: req.contestation.receipt_digest.clone(),
            original_receipt_proof,
            contestation: req.contestation,
            contestation_proof,
            checkpoint,
        })
    })
    .await?;

    Ok((StatusCode::OK, Json(body)))
}

async fn governed_correct(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<CorrectReceiptRequest>,
) -> Result<(StatusCode, Json<CorrectReceiptResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();

    let body = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;

        let correction_leaf_index = core
            .mmr
            .admit_correction(&req.correction, &state.corrector_trust)
            .map_err(|err| match err {
                CorrectionError::ContestationNotFound => governed_decision_error(
                    StatusCode::NOT_FOUND,
                    locale,
                    "REJECTED",
                    "MISSING_VERIFIABLE_BASIS",
                    "http.error.MISSING_VERIFIABLE_BASIS_CONTESTATION",
                ),
                CorrectionError::ContestationNotActive => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_CORRECTION_BINDING",
                    "http.error.CONTESTATION_NOT_ACTIVE",
                ),
                CorrectionError::ReceiptDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_CORRECTION_BINDING",
                    "http.error.INVALID_CORRECTION_BINDING_RECEIPT",
                ),
                CorrectionError::PolicyDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_CORRECTION_BINDING",
                    "http.error.INVALID_CORRECTION_BINDING_POLICY",
                ),
                CorrectionError::InvalidRecord(_) => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_CORRECTION_RECORD",
                    "http.error.INVALID_CORRECTION_RECORD",
                ),
                CorrectionError::Storage(_) => governed_decision_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "STORAGE_ERROR",
                    "STORAGE_ERROR",
                    "http.error.STORAGE_ERROR",
                ),
            })?;

        let orig_leaf_bytes = parse_blake3_digest(&req.correction.superseded_receipt_digest)
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MALFORMED_ADMITTED_DIGEST",
                    "http.error.MALFORMED_ADMITTED_DIGEST",
                )
            })?;
        let (original_receipt_leaf_index, orig_bytes) = core
            .mmr
            .receipt_evidence(&orig_leaf_bytes)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "ADMITTED_RECORD_MISSING",
                    "http.error.ADMITTED_RECORD_MISSING",
                )
            })?;

        let cont_leaf_bytes =
            parse_blake3_digest(&req.correction.contestation_digest).ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MALFORMED_ADMITTED_DIGEST",
                    "http.error.MALFORMED_ADMITTED_DIGEST",
                )
            })?;
        let (contestation_leaf_index, cont_bytes) = core
            .mmr
            .contestation_evidence(&cont_leaf_bytes)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "ADMITTED_RECORD_MISSING",
                    "http.error.ADMITTED_RECORD_MISSING",
                )
            })?;

        let original_receipt_proof = core.mmr.prove(original_receipt_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let contestation_proof = core.mmr.prove(contestation_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let correction_proof = core.mmr.prove(correction_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let checkpoint = core
            .mmr
            .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
            .map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MMR_CHECKPOINT_FAILED",
                    "http.error.MMR_CHECKPOINT_FAILED",
                )
            })?;

        Ok(CorrectReceiptResponse {
            decision: "CORRECTED".into(),
            correction_leaf_index,
            contestation_leaf_index,
            original_receipt_leaf_index,
            original_receipt_bytes_hex: hex::encode(orig_bytes),
            contestation_bytes_hex: hex::encode(cont_bytes),
            original_receipt_proof,
            contestation_proof,
            correction: req.correction,
            correction_proof,
            checkpoint,
        })
    })
    .await?;

    Ok((StatusCode::OK, Json(body)))
}

async fn governed_resolve(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ResolveReceiptRequest>,
) -> Result<(StatusCode, Json<ResolveReceiptResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();

    let body = run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;

        let resolution_leaf_index = core
            .mmr
            .admit_resolution(
                &req.resolution,
                &state.resolver_trust,
                &state.contester_trust,
                &state.corrector_trust,
            )
            .map_err(|err| match err {
                ResolutionError::ContestationNotFound => governed_decision_error(
                    StatusCode::NOT_FOUND,
                    locale,
                    "REJECTED",
                    "MISSING_VERIFIABLE_BASIS",
                    "http.error.MISSING_VERIFIABLE_BASIS_CONTESTATION",
                ),
                ResolutionError::CorrectionNotFound => governed_decision_error(
                    StatusCode::NOT_FOUND,
                    locale,
                    "REJECTED",
                    "MISSING_VERIFIABLE_BASIS",
                    "http.error.MISSING_VERIFIABLE_BASIS_CORRECTION",
                ),
                ResolutionError::ContestationAlreadyResolved => governed_decision_error(
                    StatusCode::CONFLICT,
                    locale,
                    "REJECTED",
                    "CONTESTATION_ALREADY_RESOLVED",
                    "http.error.CONTESTATION_ALREADY_RESOLVED",
                ),
                ResolutionError::ResolutionAlreadyRecorded => governed_decision_error(
                    StatusCode::CONFLICT,
                    locale,
                    "REJECTED",
                    "RESOLUTION_ALREADY_RECORDED",
                    "http.error.RESOLUTION_ALREADY_RECORDED",
                ),
                ResolutionError::ConflictingAuthority(_) => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "CONFLICTING_AUTHORITY",
                    "http.error.CONFLICTING_AUTHORITY",
                ),
                ResolutionError::ContestationNotActive => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_BINDING",
                    "http.error.CONTESTATION_NOT_ACTIVE",
                ),
                ResolutionError::ReceiptDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_BINDING",
                    "http.error.INVALID_RESOLUTION_BINDING_RECEIPT",
                ),
                ResolutionError::PolicyDigestMismatch { .. } => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_BINDING",
                    "http.error.INVALID_RESOLUTION_BINDING_POLICY",
                ),
                ResolutionError::CorrectionRequired => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_BINDING",
                    "http.error.CORRECTION_REQUIRED",
                ),
                ResolutionError::CorrectionBindingMismatch(_) => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_BINDING",
                    "http.error.INVALID_RESOLUTION_BINDING",
                ),
                ResolutionError::InvalidRecord(_) => governed_decision_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    "REJECTED",
                    "INVALID_RESOLUTION_RECORD",
                    "http.error.INVALID_RESOLUTION_RECORD",
                ),
                ResolutionError::Storage(_) => governed_decision_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "STORAGE_ERROR",
                    "STORAGE_ERROR",
                    "http.error.STORAGE_ERROR",
                ),
            })?;

        let orig_leaf_bytes =
            parse_blake3_digest(&req.resolution.receipt_digest).ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MALFORMED_ADMITTED_DIGEST",
                    "http.error.MALFORMED_ADMITTED_DIGEST",
                )
            })?;
        let (original_receipt_leaf_index, orig_bytes) = core
            .mmr
            .receipt_evidence(&orig_leaf_bytes)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "ADMITTED_RECORD_MISSING",
                    "http.error.ADMITTED_RECORD_MISSING",
                )
            })?;

        let cont_leaf_bytes =
            parse_blake3_digest(&req.resolution.contestation_digest).ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MALFORMED_ADMITTED_DIGEST",
                    "http.error.MALFORMED_ADMITTED_DIGEST",
                )
            })?;
        let (contestation_leaf_index, cont_bytes) = core
            .mmr
            .contestation_evidence(&cont_leaf_bytes)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
            .ok_or_else(|| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "ADMITTED_RECORD_MISSING",
                    "http.error.ADMITTED_RECORD_MISSING",
                )
            })?;

        let (correction_leaf_index, correction_bytes_hex, correction_proof) =
            match &req.resolution.correction_digest {
                Some(corr_digest) => {
                    let corr_leaf_bytes = parse_blake3_digest(corr_digest).ok_or_else(|| {
                        governed_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "MALFORMED_ADMITTED_DIGEST",
                            "http.error.MALFORMED_ADMITTED_DIGEST",
                        )
                    })?;
                    let (idx, bytes) = core
                        .mmr
                        .correction_evidence(&corr_leaf_bytes)
                        .map(|(i, b)| (i, b.to_vec()))
                        .ok_or_else(|| {
                            governed_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                locale,
                                "ADMITTED_RECORD_MISSING",
                                "http.error.ADMITTED_RECORD_MISSING",
                            )
                        })?;
                    let proof = core.mmr.prove(idx).map_err(|_| {
                        governed_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            locale,
                            "MMR_PROVE_FAILED",
                            "http.error.MMR_PROVE_FAILED",
                        )
                    })?;
                    (Some(idx), Some(hex::encode(bytes)), Some(proof))
                }
                None => (None, None, None),
            };

        let original_receipt_proof = core.mmr.prove(original_receipt_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let contestation_proof = core.mmr.prove(contestation_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let resolution_proof = core.mmr.prove(resolution_leaf_index).map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_PROVE_FAILED",
                "http.error.MMR_PROVE_FAILED",
            )
        })?;
        let checkpoint = core
            .mmr
            .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
            .map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MMR_CHECKPOINT_FAILED",
                    "http.error.MMR_CHECKPOINT_FAILED",
                )
            })?;

        let decision = match req.resolution.outcome {
            ResolutionOutcome::ResolvedWithSupersession
            | ResolutionOutcome::ContestationDismissed => "RESOLVED",
            ResolutionOutcome::ContestationUpheld => "UPHELD",
        };

        Ok(ResolveReceiptResponse {
            decision: decision.into(),
            outcome: req.resolution.outcome,
            resolution_leaf_index,
            contestation_leaf_index,
            original_receipt_leaf_index,
            correction_leaf_index,
            original_receipt_bytes_hex: hex::encode(orig_bytes),
            contestation_bytes_hex: hex::encode(cont_bytes),
            correction_bytes_hex,
            original_receipt_proof,
            contestation_proof,
            correction_proof,
            resolution: req.resolution,
            resolution_proof,
            checkpoint,
        })
    })
    .await?;

    Ok((StatusCode::OK, Json(body)))
}

async fn governed_checkpoint(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<MmrCheckpoint>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();
    let cp = run_blocking(&state, locale, move |state| {
        let core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
        core.mmr
            .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
            .map_err(|_| {
                governed_error(
                    StatusCode::NOT_FOUND,
                    locale,
                    "NO_CHECKPOINT_AVAILABLE",
                    "http.error.NO_CHECKPOINT_AVAILABLE",
                )
            })
    })
    .await?;
    Ok(Json(cp))
}

#[cfg(feature = "sqlite-dispatch")]
fn authenticate_operator(
    headers: &HeaderMap,
    state: &GovernedGatewayState,
    locale: Locale,
) -> Result<AuthenticatedOperator, HttpApiError> {
    let expected = format!("Bearer {}", state.operator_token);
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return Err(governed_error(
            StatusCode::UNAUTHORIZED,
            locale,
            "OPERATOR_AUTH_REQUIRED",
            "http.error.OPERATOR_AUTH_REQUIRED",
        ));
    }
    AuthenticatedOperator::from_verified_boundary(state.operator_id.clone()).map_err(|_| {
        governed_error(
            StatusCode::FORBIDDEN,
            locale,
            "INVALID_OPERATOR_IDENTITY",
            "http.error.INVALID_OPERATOR_IDENTITY",
        )
    })
}

#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchToggleRequest {
    pub reason: String,
}

#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncertainDispatchDto {
    pub caller: String,
    pub operation_hex: String,
    pub binding_hex: String,
    pub owner: String,
    pub status: String,
}

#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconcileUncertainRequest {
    pub verdict: SignedReconciliationVerdict,
}

#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconcileUncertainResponse {
    pub decision: String,
    pub verdict_digest: String,
    pub reconciled: ReconciledDispatch,
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_kill_switch_get(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let _operator = authenticate_operator(&headers, &state, locale)?;
    if state.dispatch_broker.is_none() {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    }
    let body = run_blocking(&state, locale, move |state| {
        let Some(broker) = &state.dispatch_broker else {
            return Err(governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_NOT_MOUNTED",
                "http.error.DISPATCH_BROKER_NOT_MOUNTED",
            ));
        };
        let guard = broker.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_LOCK_POISONED",
                "http.error.DISPATCH_BROKER_LOCK_POISONED",
            )
        })?;
        let ks: GlobalKillSwitchState = guard.global_kill_switch_state().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
        })?;
        let audit = guard.kill_switch_audit_log().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
        })?;
        Ok(json!({
            "kill_switch": ks,
            "audit_entries": audit.len(),
        }))
    })
    .await?;
    Ok(Json(body))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_kill_switch_disengage(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<KillSwitchToggleRequest>,
) -> Result<Json<GlobalKillSwitchState>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let operator = authenticate_operator(&headers, &state, locale)?;
    if state.dispatch_broker.is_none() {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    }
    let now_ns = (state.clock)().saturating_mul(1_000_000_000);
    let reason = req.reason;
    let next = run_blocking(&state, locale, move |state| {
        let Some(broker) = &state.dispatch_broker else {
            return Err(governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_NOT_MOUNTED",
                "http.error.DISPATCH_BROKER_NOT_MOUNTED",
            ));
        };
        let mut guard = broker.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_LOCK_POISONED",
                "http.error.DISPATCH_BROKER_LOCK_POISONED",
            )
        })?;
        guard
            .disengage_global_kill_switch_as(&operator, &reason, now_ns)
            .map_err(|_| {
                governed_error(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                    "http.error.DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                )
            })
    })
    .await?;
    Ok(Json(next))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_kill_switch_engage(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<KillSwitchToggleRequest>,
) -> Result<Json<GlobalKillSwitchState>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let operator = authenticate_operator(&headers, &state, locale)?;
    if state.dispatch_broker.is_none() {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    }
    let now_ns = (state.clock)().saturating_mul(1_000_000_000);
    let reason = req.reason;
    let next = run_blocking(&state, locale, move |state| {
        let Some(broker) = &state.dispatch_broker else {
            return Err(governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_NOT_MOUNTED",
                "http.error.DISPATCH_BROKER_NOT_MOUNTED",
            ));
        };
        let mut guard = broker.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_LOCK_POISONED",
                "http.error.DISPATCH_BROKER_LOCK_POISONED",
            )
        })?;
        guard
            .engage_global_kill_switch_as(&operator, &reason, now_ns)
            .map_err(|_| {
                governed_error(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                    "http.error.DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                )
            })
    })
    .await?;
    Ok(Json(next))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_list_uncertain(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let _operator = authenticate_operator(&headers, &state, locale)?;
    if state.dispatch_broker.is_none() {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    }
    let rows = run_blocking(&state, locale, move |state| {
        let Some(broker) = &state.dispatch_broker else {
            return Err(governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_NOT_MOUNTED",
                "http.error.DISPATCH_BROKER_NOT_MOUNTED",
            ));
        };
        let guard = broker.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_LOCK_POISONED",
                "http.error.DISPATCH_BROKER_LOCK_POISONED",
            )
        })?;
        guard.list_uncertain().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
        })
    })
    .await?;
    let uncertain: Vec<UncertainDispatchDto> = rows
        .into_iter()
        .map(|row| UncertainDispatchDto {
            caller: row.caller,
            operation_hex: row.operation.to_hex(),
            binding_hex: row.binding.to_hex(),
            owner: row.owner,
            status: "UNCERTAIN".into(),
        })
        .collect();
    Ok(Json(json!({ "uncertain": uncertain })))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_reconcile_uncertain(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ReconcileUncertainRequest>,
) -> Result<(StatusCode, Json<ReconcileUncertainResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    let operator = authenticate_operator(&headers, &state, locale)?;
    if state.dispatch_broker.is_none() {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    }

    req.verdict.verify(&state.operator_trust).map_err(|_| {
        governed_decision_error(
            StatusCode::FORBIDDEN,
            locale,
            "REJECTED",
            "INVALID_RECONCILIATION_VERDICT",
            "http.error.INVALID_RECONCILIATION_VERDICT",
        )
    })?;

    let operation = Digest32(parse_hex32(&req.verdict.operation_hex).ok_or_else(|| {
        governed_error(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_OPERATION_HEX",
            "http.error.INVALID_OPERATION_HEX",
        )
    })?);
    let binding = Digest32(parse_hex32(&req.verdict.binding_hex).ok_or_else(|| {
        governed_error(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_BINDING_HEX",
            "http.error.INVALID_BINDING_HEX",
        )
    })?);

    let (verdict_kind, receipt_bytes) = match &req.verdict.outcome {
        ReconciliationVerdictOutcome::Completed { output_hex, .. } => {
            let bytes = hex::decode(output_hex).map_err(|_| {
                governed_error(
                    StatusCode::BAD_REQUEST,
                    locale,
                    "INVALID_OUTPUT_HEX_FIELD",
                    "http.error.INVALID_OUTPUT_HEX_FIELD",
                )
            })?;
            (ReconciliationVerdictKind::Completed, bytes)
        }
        ReconciliationVerdictOutcome::Failed { reason } => (
            ReconciliationVerdictKind::Failed,
            format!("RECONCILED_FAILED:{reason}").into_bytes(),
        ),
    };

    let resolution_digest = req.verdict.object_digest();
    let resolution_json = serde_json::to_string(&req.verdict).map_err(|_| {
        governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "RECONCILIATION_SERIALIZE_FAILED",
            "http.error.RECONCILIATION_SERIALIZE_FAILED",
        )
    })?;

    let caller_for_reconcile = req.verdict.caller.clone();
    let reconciled_at = req.verdict.reconciled_at;
    let resolution_json_for_broker = resolution_json.clone();
    let reconciled = run_blocking(&state, locale, move |state| {
        let Some(broker) = &state.dispatch_broker else {
            return Err(governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_NOT_MOUNTED",
                "http.error.DISPATCH_BROKER_NOT_MOUNTED",
            ));
        };
        let mut guard = broker.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_LOCK_POISONED",
                "http.error.DISPATCH_BROKER_LOCK_POISONED",
            )
        })?;
        guard
            .reconcile_uncertain_verdict(
                &caller_for_reconcile,
                operation,
                binding,
                verdict_kind,
                &operator,
                resolution_digest,
                &resolution_json_for_broker,
                &receipt_bytes,
                reconciled_at,
            )
            .map_err(|e| {
                if e.contains("not found") {
                    governed_decision_error(
                        StatusCode::NOT_FOUND,
                        locale,
                        "REJECTED",
                        "RECONCILIATION_NOT_FOUND",
                        "http.error.RECONCILIATION_NOT_FOUND",
                    )
                } else if e.contains("mismatch") || e.contains("not uncertain") {
                    governed_decision_error(
                        StatusCode::CONFLICT,
                        locale,
                        "REJECTED",
                        "RECONCILIATION_CONFLICT",
                        "http.error.RECONCILIATION_CONFLICT",
                    )
                } else {
                    governed_decision_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        locale,
                        "REJECTED",
                        "RECONCILIATION_FAILED",
                        "http.error.RECONCILIATION_FAILED",
                    )
                }
            })
    })
    .await?;

    // Enqueue reconciliation evidence envelope into durable SQLite mirror outbox.
    let now = (state.clock)();
    let env = EvidenceEnvelope {
        record_hash: resolution_digest,
        kind: "governed-dispatch-reconciliation".into(),
        subject: operation,
        payload_digest: resolution_digest,
        policy_digest: None,
        causal_parents: vec![],
    };
    let env_json = serde_json::to_string(&env).map_err(|_| {
        governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "RECONCILIATION_SERIALIZE_FAILED",
            "http.error.RECONCILIATION_SERIALIZE_FAILED",
        )
    })?;
    run_blocking(&state, locale, move |state| {
        let mut core = state.core.lock().map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "GOVERNED_STORE_LOCK_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
        core.store
            .enqueue_mirror_envelope(
                &env.record_hash.0,
                &env.kind,
                &env_json,
                &resolution_json,
                now,
            )
            .map_err(|_| {
                governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "MIRROR_OUTBOX_ENQUEUE_FAILED",
                    "http.error.MIRROR_OUTBOX_ENQUEUE_FAILED",
                )
            })
    })
    .await?;
    let _ = replay_pending_mirrors(&state).await;

    Ok((
        StatusCode::OK,
        Json(ReconcileUncertainResponse {
            decision: "RECONCILED".into(),
            verdict_digest: resolution_digest.to_hex(),
            reconciled,
        }),
    ))
}

/// JSON file format for operator-configured trust anchors (`ARKHE_GOVERNED_TRUST_STORE`).
#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustAnchorEntry {
    pub key_id: String,
    pub public_key_hex: String,
}

#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedTrustStoreConfig {
    pub policy_trust: Vec<TrustAnchorEntry>,
    #[serde(default)]
    pub reviewer_trust: Vec<TrustAnchorEntry>,
    pub operator_trust: Vec<TrustAnchorEntry>,
    #[serde(default)]
    pub contester_trust: Vec<TrustAnchorEntry>,
    #[serde(default)]
    pub corrector_trust: Vec<TrustAnchorEntry>,
    #[serde(default)]
    pub resolver_trust: Vec<TrustAnchorEntry>,
}

/// JSON file format for host signing keys (`ARKHE_GOVERNED_SIGNING_KEYS`).
#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GovernedSigningKeysConfig {
    pub receipt_key_id: String,
    pub receipt_signing_key_hex: String,
    pub checkpoint_key_id: String,
    pub checkpoint_signing_key_hex: String,
}

/// Complete host mount configuration for `/v1/governed/*` and `/v1/policies/activate`.
#[cfg(feature = "sqlite-dispatch")]
#[derive(Debug, Clone)]
pub struct GovernedMountConfig {
    pub activation_db_path: PathBuf,
    pub dispatch_db_path: PathBuf,
    pub trust_store_path: PathBuf,
    pub signing_keys_path: PathBuf,
    pub capabilities_path: Option<PathBuf>,
    pub token: String,
    pub actor: String,
    pub operator_token: String,
    pub operator_id: String,
}

#[cfg(feature = "sqlite-dispatch")]
fn build_trust_store(entries: &[TrustAnchorEntry], label: &str) -> Result<TrustStore, String> {
    let mut store = TrustStore::new();
    for entry in entries {
        let key_bytes: [u8; 32] = hex::decode(&entry.public_key_hex)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| {
                format!(
                    "{label}: public_key_hex for key_id {:?} must be 64 hex characters",
                    entry.key_id
                )
            })?;
        store
            .insert(entry.key_id.clone(), key_bytes)
            .map_err(|e| format!("{label}: failed to insert key {:?}: {e:?}", entry.key_id))?;
    }
    Ok(store)
}

#[cfg(feature = "sqlite-dispatch")]
fn decode_signing_key(hex_str: &str, label: &str) -> Result<SigningKey, String> {
    let bytes: [u8; 32] = hex::decode(hex_str)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Build and mount the governed SQLite gateway from an explicit [`GovernedMountConfig`].
///
/// Opens `SqliteActivationStore` and initializes `CapabilityBroker` through
/// `authenticated_dispatch::open` (which uses `SqliteDispatchJournal::open_halted` so the
/// node starts fail-closed until an authenticated operator disengages the kill switch).
#[cfg(feature = "sqlite-dispatch")]
pub fn build_mounted_router(
    cfg: &GovernedMountConfig,
    evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
) -> Result<(Arc<GovernedGatewayState>, Router), String> {
    let trust_raw = std::fs::read_to_string(&cfg.trust_store_path).map_err(|e| {
        format!(
            "failed to read ARKHE_GOVERNED_TRUST_STORE {}: {e}",
            cfg.trust_store_path.display()
        )
    })?;
    let trust_cfg: GovernedTrustStoreConfig = serde_json::from_str(&trust_raw).map_err(|e| {
        format!(
            "invalid ARKHE_GOVERNED_TRUST_STORE {}: {e}",
            cfg.trust_store_path.display()
        )
    })?;
    let policy_trust = build_trust_store(&trust_cfg.policy_trust, "policy_trust")?;
    if policy_trust.is_empty() {
        return Err("policy_trust must contain at least one Ed25519 trust anchor".into());
    }
    let operator_trust = build_trust_store(&trust_cfg.operator_trust, "operator_trust")?;
    if operator_trust.is_empty() {
        return Err("operator_trust must contain at least one Ed25519 trust anchor".into());
    }
    let reviewer_trust = build_trust_store(&trust_cfg.reviewer_trust, "reviewer_trust")?;
    let contester_trust = build_trust_store(&trust_cfg.contester_trust, "contester_trust")?;
    let corrector_trust = build_trust_store(&trust_cfg.corrector_trust, "corrector_trust")?;
    let resolver_trust = build_trust_store(&trust_cfg.resolver_trust, "resolver_trust")?;

    let keys_raw = std::fs::read_to_string(&cfg.signing_keys_path).map_err(|e| {
        format!(
            "failed to read ARKHE_GOVERNED_SIGNING_KEYS {}: {e}",
            cfg.signing_keys_path.display()
        )
    })?;
    let keys_cfg: GovernedSigningKeysConfig = serde_json::from_str(&keys_raw).map_err(|e| {
        format!(
            "invalid ARKHE_GOVERNED_SIGNING_KEYS {}: {e}",
            cfg.signing_keys_path.display()
        )
    })?;
    if keys_cfg.receipt_key_id.trim().is_empty() || keys_cfg.checkpoint_key_id.trim().is_empty() {
        return Err("receipt_key_id and checkpoint_key_id must be non-empty".into());
    }
    let receipt_signer =
        decode_signing_key(&keys_cfg.receipt_signing_key_hex, "receipt_signing_key_hex")?;
    let checkpoint_signer = decode_signing_key(
        &keys_cfg.checkpoint_signing_key_hex,
        "checkpoint_signing_key_hex",
    )?;

    let capabilities_cfg = match &cfg.capabilities_path {
        Some(path) => crate::governed_executor::AllowlistedCapabilitiesConfig::from_file(path)?,
        None => crate::governed_executor::AllowlistedCapabilitiesConfig::default(),
    };
    let executor_for_broker =
        crate::governed_executor::AllowlistedCapabilityExecutor::new(capabilities_cfg.clone())?;
    let executor_for_effect =
        Arc::new(crate::governed_executor::AllowlistedCapabilityExecutor::new(capabilities_cfg)?);

    let activation_store = SqliteActivationStore::open(&cfg.activation_db_path, 5_000)?;
    let broker_context = arkhe_verify_core::policy::Context {
        policy: arkhe_verify_core::policy::Policy {
            policy_id: "governed-sqlite-gateway".into(),
            max_amount_cents: 0,
            allowed: std::collections::BTreeSet::new(),
        },
        principal_keys: std::collections::BTreeMap::new(),
        worker_keys: std::collections::BTreeMap::new(),
        audience: "arkhe-runtime/governed-gateway".into(),
        now: 0,
    };
    let broker = crate::authenticated_dispatch::open(
        DevPolicyResolver,
        broker_context,
        &cfg.dispatch_db_path,
        executor_for_broker,
    )?;

    let clock: Arc<ClockFn> = Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let executor_for_sync = Arc::clone(&executor_for_effect);
    let effect: Arc<EffectFn> = Arc::new(move |intent, input| {
        let agi_metrics = arkhe_kernel::AgiAuthorizationMetrics {
            transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
                prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 850_000,
                    capability_e6: 800_000,
                },
                prev_violations: 0,
                next: arkhe_agi_lean_bridge::AgiStateMetrics {
                    safety_e6: 950_000,
                    utility_e6: 850_000,
                    capability_e6: 850_000,
                },
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        };
        executor_for_sync.execute_with_agi_metrics(intent, input, &agi_metrics)
    });
    let async_effect: Arc<AsyncEffectFn> = Arc::new(move |intent, input| {
        let exec = Arc::clone(&executor_for_effect);
        Box::pin(async move {
            let agi_metrics = arkhe_kernel::AgiAuthorizationMetrics {
                transition: arkhe_agi_lean_bridge::AgiTransitionMetrics {
                    prev: arkhe_agi_lean_bridge::AgiStateMetrics {
                        safety_e6: 950_000,
                        utility_e6: 850_000,
                        capability_e6: 800_000,
                    },
                    prev_violations: 0,
                    next: arkhe_agi_lean_bridge::AgiStateMetrics {
                        safety_e6: 950_000,
                        utility_e6: 850_000,
                        capability_e6: 850_000,
                    },
                    next_violations: 0,
                },
                perturbed: None,
                rsi_step_delta: None,
            };
            exec.execute_with_agi_metrics_async(&intent, &input, &agi_metrics)
                .await
        })
    });

    let mut state = GovernedGatewayState::new(
        activation_store,
        cfg.token.clone(),
        cfg.actor.clone(),
        policy_trust,
        reviewer_trust,
        keys_cfg.receipt_key_id,
        receipt_signer,
        keys_cfg.checkpoint_key_id,
        checkpoint_signer,
        clock,
        effect,
    )
    .with_async_effect(async_effect)
    .with_contester_trust(contester_trust)
    .with_corrector_trust(corrector_trust)
    .with_resolver_trust(resolver_trust)
    .with_operator_trust(operator_trust)
    .with_operator_credentials(cfg.operator_token.clone(), cfg.operator_id.clone())
    .with_dispatch_broker(broker);

    if let Some(mirror) = evidence_mirror {
        state = state.with_evidence_mirror(mirror);
    }

    let state = Arc::new(state);
    let app = router(Arc::clone(&state));
    Ok((state, app))
}

/// Mount `/v1/governed/*` and `/v1/policies/activate` from operator environment variables.
///
/// Returns `Ok(None)` when none of the four required variables (`ARKHE_GOVERNED_ACTIVATION_DB`,
/// `ARKHE_GOVERNED_DISPATCH_DB`, `ARKHE_GOVERNED_TRUST_STORE`, `ARKHE_GOVERNED_SIGNING_KEYS`)
/// are set, and fails closed if only a subset is configured or validation fails.
#[cfg(feature = "sqlite-dispatch")]
pub fn build_router_from_env(
    fallback_token: &str,
    actor: &str,
    evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
) -> Result<Option<(Arc<GovernedGatewayState>, Router)>, String> {
    let env_opt = |name: &str| {
        std::env::var(name)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let activation_db = env_opt("ARKHE_GOVERNED_ACTIVATION_DB");
    let dispatch_db = env_opt("ARKHE_GOVERNED_DISPATCH_DB");
    let trust_store = env_opt("ARKHE_GOVERNED_TRUST_STORE");
    let signing_keys = env_opt("ARKHE_GOVERNED_SIGNING_KEYS");

    match (activation_db, dispatch_db, trust_store, signing_keys) {
        (None, None, None, None) => Ok(None),
        (Some(act), Some(disp), Some(trust), Some(keys)) => {
            let token = env_opt("ARKHE_GOVERNED_TOKEN")
                .unwrap_or_else(|| fallback_token.to_string());
            let operator_token = env_opt("ARKHE_GOVERNED_OPERATOR_TOKEN")
                .unwrap_or_else(|| token.clone());
            let operator_id = env_opt("ARKHE_GOVERNED_OPERATOR_ID")
                .unwrap_or_else(|| format!("operator:{actor}"));
            let cfg = GovernedMountConfig {
                activation_db_path: PathBuf::from(act),
                dispatch_db_path: PathBuf::from(disp),
                trust_store_path: PathBuf::from(trust),
                signing_keys_path: PathBuf::from(keys),
                capabilities_path: env_opt("ARKHE_GOVERNED_CAPABILITIES").map(PathBuf::from),
                token,
                actor: actor.to_string(),
                operator_token,
                operator_id,
            };
            build_mounted_router(&cfg, evidence_mirror).map(Some)
        }
        _ => Err(
            "ARKHE_GOVERNED_ACTIVATION_DB, ARKHE_GOVERNED_DISPATCH_DB, ARKHE_GOVERNED_TRUST_STORE, and ARKHE_GOVERNED_SIGNING_KEYS must all be set together to mount /v1/governed/*"
                .to_string(),
        ),
    }
}
