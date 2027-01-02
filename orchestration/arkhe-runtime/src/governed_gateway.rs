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
use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::work::{RequestIdentity, WorkIntent, WorkIntentType};
use arkhe_core::{CanonicalEncode, Digest32};
use arkhe_governance::activation::ActivationError;
use arkhe_governance::policy_bundle::{SignaturePolicy, SignedPolicyBundle, TrustStore};
use arkhe_kernel::activation_sqlite::SqliteActivationStore;
use arkhe_kernel::governed_execution::{
    finalize_governed_execution, parse_blake3_digest, prepare_governed_execution_with_review,
    ContestationError, ContestationRecord, CorrectionError, CorrectionRecord, ExecutionReceipt,
    GovernedOutcome, GovernedPreparationOutcome, MmrCheckpoint, MmrLeafKind, MmrLog,
    PreparedGovernedExecution, ReceiptOutcome, ResolutionError, ResolutionOutcome,
    ResolutionRecord, ReviewApproval, EXECUTION_RECEIPT_SCHEMA,
};
use arkhe_l10n::Locale;
use arkhe_verify_core::rbb::mmr::Proof;
use arkhe_warden::{
    canonical_grant_id, CheckGrantRequest, GrantCheckDecision, UnixSocketWardenClient, WardenClient,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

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
/// keyed by its canonical MMR leaf hash so `/v1/evidence/{digest}` can serve it,
/// preserving deterministic first-appearance `causal_parents`.
pub fn receipt_to_evidence_envelope(
    receipt: &ExecutionReceipt,
    causal_parents: Vec<Digest32>,
) -> EvidenceEnvelope {
    let record_hash = Digest32(receipt.leaf_hash());
    let subject = parse_blake3_digest(&receipt.intent_digest)
        .map(Digest32)
        .unwrap_or(record_hash);
    let policy_digest = receipt
        .active_candidate_digest
        .as_deref()
        .and_then(parse_blake3_digest)
        .map(Digest32);
    let mut deduped_parents = Vec::with_capacity(causal_parents.len());
    for parent in causal_parents {
        if !deduped_parents.contains(&parent) {
            deduped_parents.push(parent);
        }
    }
    EvidenceEnvelope {
        record_hash,
        kind: "governed-execution-receipt".into(),
        subject,
        payload_digest: receipt.object_digest(),
        policy_digest,
        causal_parents: deduped_parents,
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
pub type AsyncEffectFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;
pub type AsyncEffectFn = dyn Fn(WorkIntent, Vec<u8>) -> AsyncEffectFuture + Send + Sync;
pub type ClockFn = dyn Fn() -> i64 + Send + Sync;

const DEFAULT_WRITER_QUEUE_CAPACITY: usize = 256;
const DEFAULT_READER_POOL_SIZE: usize = 8;
const ACTIVATION_READER_BUSY_TIMEOUT_MS: u64 = 5_000;

fn wrap_sync_effect(effect: Arc<EffectFn>) -> Arc<AsyncEffectFn> {
    Arc::new(move |intent: WorkIntent, input: Vec<u8>| {
        let effect = Arc::clone(&effect);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || (effect)(&intent, &input))
                .await
                .map_err(|e| format!("effect task join failed: {e}"))?
        })
    })
}

use crate::sqlite_actor::{
    SqliteReaderPool, SqliteWriterActor, WriterActorError as ActorCallError,
};

struct FinalizedExecutionPayload {
    outcome: GovernedOutcome,
    receipt_proof: Proof,
    activation_leaf_hex: Option<String>,
    activation_proof: Option<Proof>,
    checkpoint: MmrCheckpoint,
}

enum PrepareExecutionResult {
    Immediate(FinalizedExecutionPayload),
    Ready(PreparedGovernedExecution),
}

struct ContestationAdmittedPayload {
    contestation_leaf_index: u64,
    original_receipt_leaf_index: u64,
    original_receipt_bytes: Vec<u8>,
    original_receipt_proof: Proof,
    contestation_proof: Proof,
    checkpoint: MmrCheckpoint,
}

struct CorrectionAdmittedPayload {
    correction_leaf_index: u64,
    contestation_leaf_index: u64,
    original_receipt_leaf_index: u64,
    original_receipt_bytes: Vec<u8>,
    contestation_bytes: Vec<u8>,
    original_receipt_proof: Proof,
    contestation_proof: Proof,
    correction_proof: Proof,
    checkpoint: MmrCheckpoint,
}

struct ResolutionAdmittedPayload {
    resolution_leaf_index: u64,
    contestation_leaf_index: u64,
    original_receipt_leaf_index: u64,
    correction_leaf_index: Option<u64>,
    original_receipt_bytes: Vec<u8>,
    contestation_bytes: Vec<u8>,
    correction_bytes_hex: Option<String>,
    original_receipt_proof: Proof,
    contestation_proof: Proof,
    correction_proof: Option<Proof>,
    resolution_proof: Proof,
    checkpoint: MmrCheckpoint,
}

#[derive(Debug)]
enum GovernedStageError {
    Storage(String),
    MmrPoisoned,
    MmrProve,
    MmrCheckpoint,
    MalformedAdmittedDigest,
    AdmittedRecordMissing,
    Activation(ActivationError),
    Contestation(ContestationError),
    Correction(CorrectionError),
    Resolution(ResolutionError),
}

enum GovernedWriterCmd {
    ActivateBundle {
        bundle: SignedPolicyBundle,
        candidate_bytes: Vec<u8>,
        policy_trust: TrustStore,
        now: i64,
        reply: tokio::sync::oneshot::Sender<
            Result<arkhe_governance::activation::Activated, GovernedStageError>,
        >,
    },
    #[cfg(feature = "sqlite-dispatch")]
    RecordKillSwitchRejection {
        receipt: ExecutionReceipt,
        target: Digest32,
        causal_parents: Vec<Digest32>,
        now: i64,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        reply: tokio::sync::oneshot::Sender<
            Result<(ExecutionReceipt, Proof, MmrCheckpoint), GovernedStageError>,
        >,
    },
    PrepareExecution {
        policy_id: String,
        intent: WorkIntent,
        action_input: Vec<u8>,
        approval: Option<ReviewApproval>,
        policy_trust: TrustStore,
        reviewer_trust: TrustStore,
        receipt_key_id: String,
        receipt_signer: SigningKey,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        now: i64,
        reply: tokio::sync::oneshot::Sender<Result<PrepareExecutionResult, GovernedStageError>>,
    },
    FinalizeExecution {
        prepared: PreparedGovernedExecution,
        effect_output: Vec<u8>,
        causal_parents: Vec<Digest32>,
        receipt_key_id: String,
        receipt_signer: SigningKey,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        now: i64,
        reply: tokio::sync::oneshot::Sender<Result<FinalizedExecutionPayload, GovernedStageError>>,
    },
    AdmitContestation {
        contestation: ContestationRecord,
        contester_trust: TrustStore,
        now: i64,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        reply:
            tokio::sync::oneshot::Sender<Result<ContestationAdmittedPayload, GovernedStageError>>,
    },
    AdmitCorrection {
        correction: CorrectionRecord,
        corrector_trust: TrustStore,
        now: i64,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        reply: tokio::sync::oneshot::Sender<Result<CorrectionAdmittedPayload, GovernedStageError>>,
    },
    AdmitResolution {
        resolution: ResolutionRecord,
        resolver_trust: TrustStore,
        contester_trust: TrustStore,
        corrector_trust: TrustStore,
        now: i64,
        checkpoint_key_id: String,
        checkpoint_signer: SigningKey,
        reply: tokio::sync::oneshot::Sender<Result<ResolutionAdmittedPayload, GovernedStageError>>,
    },
    #[cfg(feature = "sqlite-dispatch")]
    EnqueueMirrorEnvelope {
        record_hash: [u8; 32],
        kind: String,
        env_json: String,
        payload_json: String,
        now: i64,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    MarkMirrorMirrored {
        seq: u64,
        now: i64,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    RecordMirrorError {
        seq: u64,
        err: String,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
}

fn build_finalized_payload(
    store: &mut SqliteActivationStore,
    mmr: &MmrLog,
    outcome: GovernedOutcome,
    causal_parents: Vec<Digest32>,
    now: i64,
    checkpoint_key_id: &str,
    checkpoint_signer: &SigningKey,
) -> Result<FinalizedExecutionPayload, GovernedStageError> {
    let receipt_proof = mmr
        .prove(outcome.receipt_leaf_index)
        .map_err(|_| GovernedStageError::MmrProve)?;
    let (activation_leaf_hex, activation_proof) = match outcome.activation_leaf_index {
        Some(idx) => {
            let leaf = mmr
                .entries()
                .get(usize::try_from(idx).unwrap_or(usize::MAX))
                .map(|e| hex::encode(e.record));
            let proof = mmr.prove(idx).ok();
            (leaf, proof)
        }
        None => (None, None),
    };
    let checkpoint = mmr
        .sign_checkpoint(now, checkpoint_key_id, checkpoint_signer)
        .map_err(|_| GovernedStageError::MmrCheckpoint)?;
    enqueue_receipt_and_checkpoint_for_mirror(
        store,
        &outcome.receipt,
        causal_parents,
        &checkpoint,
        now,
    )
    .map_err(GovernedStageError::Storage)?;
    Ok(FinalizedExecutionPayload {
        outcome,
        receipt_proof,
        activation_leaf_hex,
        activation_proof,
        checkpoint,
    })
}

fn latch_mmr_corrupted(mmr_corrupted: &AtomicBool, lock_name: &'static str) {
    let was_latched = mmr_corrupted.swap(true, Ordering::AcqRel);
    if !was_latched {
        tracing::error!(
            lock = lock_name,
            "FAIL_CLOSED: lock mmr_snapshot do GovernedGatewayState envenenado — trava permanente de corrupção ativada"
        );
    }
}

fn lock_mmr_read<'a>(
    mmr_snapshot: &'a RwLock<MmrLog>,
    mmr_corrupted: &AtomicBool,
    lock_name: &'static str,
) -> Result<RwLockReadGuard<'a, MmrLog>, GovernedStageError> {
    if mmr_corrupted.load(Ordering::Acquire) {
        return Err(GovernedStageError::MmrPoisoned);
    }
    if mmr_snapshot.is_poisoned() {
        latch_mmr_corrupted(mmr_corrupted, lock_name);
        return Err(GovernedStageError::MmrPoisoned);
    }
    mmr_snapshot.read().map_err(|_| {
        latch_mmr_corrupted(mmr_corrupted, lock_name);
        GovernedStageError::MmrPoisoned
    })
}

fn lock_mmr_write<'a>(
    mmr_snapshot: &'a RwLock<MmrLog>,
    mmr_corrupted: &AtomicBool,
    lock_name: &'static str,
) -> Result<RwLockWriteGuard<'a, MmrLog>, GovernedStageError> {
    if mmr_corrupted.load(Ordering::Acquire) {
        return Err(GovernedStageError::MmrPoisoned);
    }
    if mmr_snapshot.is_poisoned() {
        latch_mmr_corrupted(mmr_corrupted, lock_name);
        return Err(GovernedStageError::MmrPoisoned);
    }
    mmr_snapshot.write().map_err(|_| {
        latch_mmr_corrupted(mmr_corrupted, lock_name);
        GovernedStageError::MmrPoisoned
    })
}

struct GovernedWriterHandle {
    actor: SqliteWriterActor<GovernedWriterCmd>,
}

impl GovernedWriterHandle {
    fn spawn(
        store: SqliteActivationStore,
        mmr_snapshot: Arc<RwLock<MmrLog>>,
        mmr_corrupted: Arc<AtomicBool>,
        queue_capacity: usize,
    ) -> Self {
        let actor = SqliteWriterActor::spawn(
            "arkhe-governed-writer",
            queue_capacity,
            store,
            move |store, cmd| match cmd {
                GovernedWriterCmd::ActivateBundle {
                    bundle,
                    candidate_bytes,
                    policy_trust,
                    now,
                    reply,
                } => {
                    // Fail closed before mutating SQLite if the MMR snapshot is already poisoned.
                    let res = if mmr_corrupted.load(Ordering::Acquire) || mmr_snapshot.is_poisoned()
                    {
                        latch_mmr_corrupted(&mmr_corrupted, "ActivateBundle.precheck");
                        Err(GovernedStageError::MmrPoisoned)
                    } else {
                        // Commit SQLite transaction first without holding the MMR read snapshot lock.
                        match store.activate_bundle(
                            &bundle,
                            &candidate_bytes,
                            &policy_trust,
                            SignaturePolicy::Required,
                            now,
                        ) {
                            Ok(activated) => {
                                // Update MMR snapshot strictly AFTER SQLite commit.
                                match lock_mmr_write(
                                    &mmr_snapshot,
                                    &mmr_corrupted,
                                    "ActivateBundle.write",
                                ) {
                                    Ok(mut mmr) => match store.reconcile_outbox(|rec| {
                                        mmr.project_outbox_record(rec).map(|_| ())
                                    }) {
                                        Ok(_) => Ok(activated),
                                        Err(e) => Err(GovernedStageError::Storage(format!(
                                            "outbox reconcile failed: {e:?}"
                                        ))),
                                    },
                                    Err(e) => Err(e),
                                }
                            }
                            Err(e) => Err(GovernedStageError::Activation(e)),
                        }
                    };
                    let _ = reply.send(res);
                }
                #[cfg(feature = "sqlite-dispatch")]
                GovernedWriterCmd::RecordKillSwitchRejection {
                    receipt,
                    target,
                    causal_parents,
                    now,
                    checkpoint_key_id,
                    checkpoint_signer,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr = lock_mmr_write(
                            &mmr_snapshot,
                            &mmr_corrupted,
                            "RecordKillSwitchRejection.write",
                        )?;
                        let leaf_idx = mmr
                            .append_receipt_with_target(
                                &receipt,
                                MmrLeafKind::ExecutionReceiptRejected,
                                Some(target),
                            )
                            .map_err(|e| {
                                GovernedStageError::Storage(format!(
                                    "falha ao anexar recibo de kill-switch no MMR: {e:?}"
                                ))
                            })?;
                        let receipt_proof = mmr
                            .prove(leaf_idx)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let checkpoint = mmr
                            .sign_checkpoint(now, &checkpoint_key_id, &checkpoint_signer)
                            .map_err(|_| GovernedStageError::MmrCheckpoint)?;
                        let _ = enqueue_receipt_and_checkpoint_for_mirror(
                            store,
                            &receipt,
                            causal_parents,
                            &checkpoint,
                            now,
                        );
                        Ok((receipt, receipt_proof, checkpoint))
                    })();
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::PrepareExecution {
                    policy_id,
                    intent,
                    action_input,
                    approval,
                    policy_trust,
                    reviewer_trust,
                    receipt_key_id,
                    receipt_signer,
                    checkpoint_key_id,
                    checkpoint_signer,
                    now,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr = lock_mmr_write(
                            &mmr_snapshot,
                            &mmr_corrupted,
                            "PrepareExecution.write",
                        )?;
                        // Fail-closed: nenhum efeito externo pode ser admitido ou despachado
                        // sem ao menos um causal_parent autenticado em `intent.context_refs`.
                        if crate::exec_dispatch::is_external_effect_intent(&intent.intent_type)
                            && intent.context_refs.is_empty()
                        {
                            let mut receipt = ExecutionReceipt {
                                schema: EXECUTION_RECEIPT_SCHEMA.into(),
                                policy_id: policy_id.clone(),
                                policy_version: None,
                                policy_bundle_digest: None,
                                active_candidate_digest: None,
                                activation_event_digest: None,
                                intent_digest: format!("blake3:{}", intent.digest().to_hex()),
                                action_input_digest: format!(
                                    "blake3:{}",
                                    intent.parameters_digest.to_hex()
                                ),
                                outcome: ReceiptOutcome::Rejected {
                                    reason: "FAIL_CLOSED: efeito externo exige ao menos um causal_parent autenticado em context_refs_hex".into(),
                                },
                                executed_at: now,
                                signer_key_id: receipt_key_id.clone(),
                                signature_hex: String::new(),
                            };
                            receipt.sign(&receipt_signer);
                            let receipt_leaf_index = mmr
                                .append_receipt_with_target(
                                    &receipt,
                                    MmrLeafKind::ExecutionReceiptRejected,
                                    Some(intent.target),
                                )
                                .map_err(|e| {
                                    GovernedStageError::Storage(format!(
                                        "falha ao anexar recibo rejeitado no MMR: {e:?}"
                                    ))
                                })?;
                            let outcome = GovernedOutcome {
                                receipt,
                                receipt_leaf_index,
                                activation_leaf_index: None,
                                output: None,
                            };
                            let payload = build_finalized_payload(
                                store,
                                &mmr,
                                outcome,
                                vec![],
                                now,
                                &checkpoint_key_id,
                                &checkpoint_signer,
                            )?;
                            return Ok(PrepareExecutionResult::Immediate(payload));
                        }
                        let prepared = prepare_governed_execution_with_review(
                            store,
                            &mut mmr,
                            &policy_id,
                            &intent,
                            &action_input,
                            approval.as_ref(),
                            &policy_trust,
                            &reviewer_trust,
                            &receipt_key_id,
                            &receipt_signer,
                            now,
                        )
                        .map_err(GovernedStageError::Storage)?;
                        match prepared {
                            GovernedPreparationOutcome::EarlyOutcome(outcome) => {
                                let payload = build_finalized_payload(
                                    store,
                                    &mmr,
                                    outcome,
                                    intent.context_refs.clone(),
                                    now,
                                    &checkpoint_key_id,
                                    &checkpoint_signer,
                                )?;
                                Ok(PrepareExecutionResult::Immediate(payload))
                            }
                            GovernedPreparationOutcome::ReadyToExecute(ctx) => {
                                Ok(PrepareExecutionResult::Ready(ctx))
                            }
                        }
                    })();
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::FinalizeExecution {
                    prepared,
                    effect_output,
                    causal_parents,
                    receipt_key_id,
                    receipt_signer,
                    checkpoint_key_id,
                    checkpoint_signer,
                    now,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr = lock_mmr_write(
                            &mmr_snapshot,
                            &mmr_corrupted,
                            "FinalizeExecution.write",
                        )?;
                        let outcome = finalize_governed_execution(
                            &mut mmr,
                            prepared,
                            effect_output,
                            &receipt_key_id,
                            &receipt_signer,
                        )
                        .map_err(GovernedStageError::Storage)?;
                        build_finalized_payload(
                            store,
                            &mmr,
                            outcome,
                            causal_parents,
                            now,
                            &checkpoint_key_id,
                            &checkpoint_signer,
                        )
                    })();
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::AdmitContestation {
                    contestation,
                    contester_trust,
                    now,
                    checkpoint_key_id,
                    checkpoint_signer,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr = lock_mmr_write(
                            &mmr_snapshot,
                            &mmr_corrupted,
                            "AdmitContestation.write",
                        )?;
                        let contestation_leaf_index = mmr
                            .admit_contestation(&contestation, &contester_trust)
                            .map_err(GovernedStageError::Contestation)?;
                        let orig_leaf_bytes = parse_blake3_digest(&contestation.receipt_digest)
                            .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                        let (original_receipt_leaf_index, original_receipt_bytes) = mmr
                            .receipt_evidence(&orig_leaf_bytes)
                            .map(|(idx, bytes)| (idx, bytes.to_vec()))
                            .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                        let original_receipt_proof = mmr
                            .prove(original_receipt_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let contestation_proof = mmr
                            .prove(contestation_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let checkpoint = mmr
                            .sign_checkpoint(now, &checkpoint_key_id, &checkpoint_signer)
                            .map_err(|_| GovernedStageError::MmrCheckpoint)?;
                        Ok(ContestationAdmittedPayload {
                            contestation_leaf_index,
                            original_receipt_leaf_index,
                            original_receipt_bytes,
                            original_receipt_proof,
                            contestation_proof,
                            checkpoint,
                        })
                    })();
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::AdmitCorrection {
                    correction,
                    corrector_trust,
                    now,
                    checkpoint_key_id,
                    checkpoint_signer,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr =
                            lock_mmr_write(&mmr_snapshot, &mmr_corrupted, "AdmitCorrection.write")?;
                        let correction_leaf_index = mmr
                            .admit_correction(&correction, &corrector_trust)
                            .map_err(GovernedStageError::Correction)?;
                        let orig_leaf_bytes =
                            parse_blake3_digest(&correction.superseded_receipt_digest)
                                .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                        let (original_receipt_leaf_index, original_receipt_bytes) = mmr
                            .receipt_evidence(&orig_leaf_bytes)
                            .map(|(idx, bytes)| (idx, bytes.to_vec()))
                            .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                        let cont_leaf_bytes = parse_blake3_digest(&correction.contestation_digest)
                            .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                        let (contestation_leaf_index, contestation_bytes) = mmr
                            .contestation_evidence(&cont_leaf_bytes)
                            .map(|(idx, bytes)| (idx, bytes.to_vec()))
                            .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                        let original_receipt_proof = mmr
                            .prove(original_receipt_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let contestation_proof = mmr
                            .prove(contestation_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let correction_proof = mmr
                            .prove(correction_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let checkpoint = mmr
                            .sign_checkpoint(now, &checkpoint_key_id, &checkpoint_signer)
                            .map_err(|_| GovernedStageError::MmrCheckpoint)?;
                        Ok(CorrectionAdmittedPayload {
                            correction_leaf_index,
                            contestation_leaf_index,
                            original_receipt_leaf_index,
                            original_receipt_bytes,
                            contestation_bytes,
                            original_receipt_proof,
                            contestation_proof,
                            correction_proof,
                            checkpoint,
                        })
                    })();
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::AdmitResolution {
                    resolution,
                    resolver_trust,
                    contester_trust,
                    corrector_trust,
                    now,
                    checkpoint_key_id,
                    checkpoint_signer,
                    reply,
                } => {
                    let res = (|| {
                        let mut mmr =
                            lock_mmr_write(&mmr_snapshot, &mmr_corrupted, "AdmitResolution.write")?;
                        let resolution_leaf_index = mmr
                            .admit_resolution(
                                &resolution,
                                &resolver_trust,
                                &contester_trust,
                                &corrector_trust,
                            )
                            .map_err(GovernedStageError::Resolution)?;
                        let orig_leaf_bytes = parse_blake3_digest(&resolution.receipt_digest)
                            .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                        let (original_receipt_leaf_index, original_receipt_bytes) = mmr
                            .receipt_evidence(&orig_leaf_bytes)
                            .map(|(idx, bytes)| (idx, bytes.to_vec()))
                            .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                        let cont_leaf_bytes = parse_blake3_digest(&resolution.contestation_digest)
                            .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                        let (contestation_leaf_index, contestation_bytes) = mmr
                            .contestation_evidence(&cont_leaf_bytes)
                            .map(|(idx, bytes)| (idx, bytes.to_vec()))
                            .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                        let (correction_leaf_index, correction_bytes_hex, correction_proof) =
                            match &resolution.correction_digest {
                                Some(corr_digest) => {
                                    let corr_leaf_bytes = parse_blake3_digest(corr_digest)
                                        .ok_or(GovernedStageError::MalformedAdmittedDigest)?;
                                    let (idx, bytes) = mmr
                                        .correction_evidence(&corr_leaf_bytes)
                                        .map(|(i, b)| (i, b.to_vec()))
                                        .ok_or(GovernedStageError::AdmittedRecordMissing)?;
                                    let proof =
                                        mmr.prove(idx).map_err(|_| GovernedStageError::MmrProve)?;
                                    (Some(idx), Some(hex::encode(bytes)), Some(proof))
                                }
                                None => (None, None, None),
                            };
                        let original_receipt_proof = mmr
                            .prove(original_receipt_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let contestation_proof = mmr
                            .prove(contestation_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let resolution_proof = mmr
                            .prove(resolution_leaf_index)
                            .map_err(|_| GovernedStageError::MmrProve)?;
                        let checkpoint = mmr
                            .sign_checkpoint(now, &checkpoint_key_id, &checkpoint_signer)
                            .map_err(|_| GovernedStageError::MmrCheckpoint)?;
                        Ok(ResolutionAdmittedPayload {
                            resolution_leaf_index,
                            contestation_leaf_index,
                            original_receipt_leaf_index,
                            correction_leaf_index,
                            original_receipt_bytes,
                            contestation_bytes,
                            correction_bytes_hex,
                            original_receipt_proof,
                            contestation_proof,
                            correction_proof,
                            resolution_proof,
                            checkpoint,
                        })
                    })();
                    let _ = reply.send(res);
                }
                #[cfg(feature = "sqlite-dispatch")]
                GovernedWriterCmd::EnqueueMirrorEnvelope {
                    record_hash,
                    kind,
                    env_json,
                    payload_json,
                    now,
                    reply,
                } => {
                    let res = store
                        .enqueue_mirror_envelope(&record_hash, &kind, &env_json, &payload_json, now)
                        .map(|_| ());
                    let _ = reply.send(res);
                }
                GovernedWriterCmd::MarkMirrorMirrored { seq, now, reply } => {
                    let _ = reply.send(store.mark_mirror_envelope_mirrored(seq, now));
                }
                GovernedWriterCmd::RecordMirrorError { seq, err, reply } => {
                    let _ = reply.send(store.record_mirror_envelope_error(seq, &err));
                }
            },
            |store| {
                let _ = store.checkpoint_wal_truncate();
            },
        );
        Self { actor }
    }

    async fn call<T, E, F>(&self, make_cmd: F) -> Result<T, ActorCallError<E>>
    where
        F: FnOnce(tokio::sync::oneshot::Sender<Result<T, E>>) -> GovernedWriterCmd,
    {
        self.actor.call(make_cmd).await
    }

    async fn shutdown(&self) {
        self.actor.shutdown().await;
    }
}

struct ActivationReaderPool {
    pool: SqliteReaderPool<SqliteActivationStore>,
}

impl ActivationReaderPool {
    fn new(db_path: PathBuf, max_readers: usize) -> Self {
        let pool = SqliteReaderPool::new(max_readers, false, move || {
            SqliteActivationStore::open_read_only(&db_path, ACTIVATION_READER_BUSY_TIMEOUT_MS)
        });
        Self { pool }
    }

    async fn with_reader<T, F>(&self, f: F) -> Result<T, String>
    where
        T: Send + 'static,
        F: FnOnce(&SqliteActivationStore) -> Result<T, String> + Send + 'static,
    {
        self.pool.read(f).await
    }

    fn with_reader_sync<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&SqliteActivationStore) -> Result<T, String>,
    {
        self.pool.read_sync(f)
    }

    async fn close(&self) {
        self.pool.close().await;
    }
}

#[cfg(feature = "sqlite-dispatch")]
enum DispatchBrokerCmd {
    CheckGlobalKillSwitch {
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    GlobalKillSwitchState {
        reply: std::sync::mpsc::SyncSender<Result<GlobalKillSwitchState, String>>,
    },
    GlobalKillSwitchStateAndAuditCount {
        reply: tokio::sync::oneshot::Sender<Result<(GlobalKillSwitchState, usize), String>>,
    },
    DisengageKillSwitch {
        operator: AuthenticatedOperator,
        reason: String,
        now_ns: i64,
        reply: tokio::sync::oneshot::Sender<Result<GlobalKillSwitchState, String>>,
    },
    EngageKillSwitch {
        operator: AuthenticatedOperator,
        reason: String,
        now_ns: i64,
        reply: tokio::sync::oneshot::Sender<Result<GlobalKillSwitchState, String>>,
    },
    ListUncertain {
        reply: tokio::sync::oneshot::Sender<
            Result<Vec<arkhe_kernel::broker_sqlite::UncertainDispatch>, String>,
        >,
    },
    ReserveDispatch {
        caller: String,
        op_id: Digest32,
        binding: Digest32,
        reply: tokio::sync::oneshot::Sender<Result<Reservation, String>>,
    },
    CompleteDispatch {
        caller: String,
        op_id: Digest32,
        binding: Digest32,
        output: Vec<u8>,
        reply: tokio::sync::oneshot::Sender<Result<(), String>>,
    },
    ReconcileUncertainVerdict {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        verdict_kind: ReconciliationVerdictKind,
        operator: AuthenticatedOperator,
        resolution_digest: Digest32,
        resolution_json: String,
        receipt_bytes: Vec<u8>,
        reconciled_at: i64,
        reply: tokio::sync::oneshot::Sender<Result<ReconciledDispatch, String>>,
    },
}

#[cfg(feature = "sqlite-dispatch")]
struct DispatchBrokerHandle {
    actor: SqliteWriterActor<DispatchBrokerCmd>,
}

#[cfg(feature = "sqlite-dispatch")]
impl DispatchBrokerHandle {
    fn spawn(broker: MountedCapabilityBroker, queue_capacity: usize) -> Self {
        let actor = SqliteWriterActor::spawn(
            "arkhe-dispatch-broker-writer",
            queue_capacity,
            broker,
            |broker, cmd| match cmd {
                DispatchBrokerCmd::CheckGlobalKillSwitch { reply } => {
                    let _ = reply.send(broker.check_global_kill_switch());
                }
                DispatchBrokerCmd::GlobalKillSwitchState { reply } => {
                    let _ = reply.send(broker.global_kill_switch_state());
                }
                DispatchBrokerCmd::GlobalKillSwitchStateAndAuditCount { reply } => {
                    let res = (|| {
                        let ks = broker.global_kill_switch_state()?;
                        let audit = broker.kill_switch_audit_log()?;
                        Ok((ks, audit.len()))
                    })();
                    let _ = reply.send(res);
                }
                DispatchBrokerCmd::DisengageKillSwitch {
                    operator,
                    reason,
                    now_ns,
                    reply,
                } => {
                    let _ = reply
                        .send(broker.disengage_global_kill_switch_as(&operator, &reason, now_ns));
                }
                DispatchBrokerCmd::EngageKillSwitch {
                    operator,
                    reason,
                    now_ns,
                    reply,
                } => {
                    let _ =
                        reply.send(broker.engage_global_kill_switch_as(&operator, &reason, now_ns));
                }
                DispatchBrokerCmd::ListUncertain { reply } => {
                    let _ = reply.send(broker.list_uncertain());
                }
                DispatchBrokerCmd::ReserveDispatch {
                    caller,
                    op_id,
                    binding,
                    reply,
                } => {
                    let _ = reply.send(broker.reserve_dispatch(&caller, op_id, binding));
                }
                DispatchBrokerCmd::CompleteDispatch {
                    caller,
                    op_id,
                    binding,
                    output,
                    reply,
                } => {
                    let _ = reply.send(broker.complete_dispatch(&caller, op_id, binding, &output));
                }
                DispatchBrokerCmd::ReconcileUncertainVerdict {
                    caller,
                    operation,
                    binding,
                    verdict_kind,
                    operator,
                    resolution_digest,
                    resolution_json,
                    receipt_bytes,
                    reconciled_at,
                    reply,
                } => {
                    let _ = reply.send(broker.reconcile_uncertain_verdict(
                        &caller,
                        operation,
                        binding,
                        verdict_kind,
                        &operator,
                        resolution_digest,
                        &resolution_json,
                        &receipt_bytes,
                        reconciled_at,
                    ));
                }
            },
            |broker| {
                let _ = broker.journal_mut().checkpoint_wal_truncate();
            },
        );
        Self { actor }
    }

    async fn call<T, F>(&self, make_cmd: F) -> Result<T, ActorCallError<String>>
    where
        F: FnOnce(tokio::sync::oneshot::Sender<Result<T, String>>) -> DispatchBrokerCmd,
    {
        self.actor.call(make_cmd).await
    }

    fn call_blocking<T, F>(&self, make_cmd: F) -> Result<T, String>
    where
        F: FnOnce(std::sync::mpsc::SyncSender<Result<T, String>>) -> DispatchBrokerCmd,
    {
        self.actor.call_blocking(make_cmd).map_err(|err| match err {
            ActorCallError::Overloaded => "dispatch broker queue overloaded".to_string(),
            ActorCallError::Closed => "dispatch broker actor shut down".to_string(),
            ActorCallError::Inner(msg) => msg,
        })
    }

    async fn shutdown(&self) {
        self.actor.shutdown().await;
    }
}

/// Counts of leaves currently recorded in the gateway's append-only MMR.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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
    // Drop readers before writer so WAL read marks are released prior to truncation.
    readers: ActivationReaderPool,
    writer: GovernedWriterHandle,
    mmr_snapshot: Arc<RwLock<MmrLog>>,
    mmr_corrupted: Arc<AtomicBool>,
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
    async_effect: Arc<AsyncEffectFn>,
    pub evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
    pub evidence_reader: Arc<dyn EvidenceReader>,
    warden: Arc<dyn WardenClient>,
    agi_protocol_verifier: Arc<dyn arkhe_runtime_client::AgiProtocolVerifier>,
    #[cfg(feature = "sqlite-dispatch")]
    dispatch_broker: Option<Arc<DispatchBrokerHandle>>,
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
        evidence_reader: Arc<dyn EvidenceReader>,
        warden: Arc<dyn WardenClient>,
    ) -> Self {
        Self::new_with_queue_capacity(
            store,
            token,
            actor,
            policy_trust,
            reviewer_trust,
            receipt_key_id,
            receipt_signer,
            checkpoint_key_id,
            checkpoint_signer,
            clock,
            effect,
            evidence_reader,
            warden,
            DEFAULT_WRITER_QUEUE_CAPACITY,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_queue_capacity(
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
        evidence_reader: Arc<dyn EvidenceReader>,
        warden: Arc<dyn WardenClient>,
        writer_queue_capacity: usize,
    ) -> Self {
        let token = token.into();
        let actor = actor.into();
        let operator_token = token.clone();
        let operator_id = format!("operator:{actor}");
        let db_path = store.db_path().to_path_buf();
        let mmr_snapshot = Arc::new(RwLock::new(MmrLog::new()));
        let mmr_corrupted = Arc::new(AtomicBool::new(false));
        let writer = GovernedWriterHandle::spawn(
            store,
            Arc::clone(&mmr_snapshot),
            Arc::clone(&mmr_corrupted),
            writer_queue_capacity,
        );
        let readers = ActivationReaderPool::new(db_path, DEFAULT_READER_POOL_SIZE);
        let async_effect = wrap_sync_effect(Arc::clone(&effect));
        Self {
            readers,
            writer,
            mmr_snapshot,
            mmr_corrupted,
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
            async_effect,
            evidence_mirror: None,
            evidence_reader,
            warden,
            agi_protocol_verifier: Arc::new(
                arkhe_runtime_client::StatefulAgiProtocolVerifier::new(),
            ),
            #[cfg(feature = "sqlite-dispatch")]
            dispatch_broker: None,
        }
    }

    /// Anexa um verificador *fail-closed* [`arkhe_runtime_client::AgiProtocolVerifier`] ao `GovernedGatewayState`.
    pub fn with_agi_protocol_verifier(
        mut self,
        verifier: Arc<dyn arkhe_runtime_client::AgiProtocolVerifier>,
    ) -> Self {
        self.agi_protocol_verifier = verifier;
        self
    }

    /// Replace the effect executor with a native async closure that executes outside
    /// all SQLite writer actors.
    pub fn with_async_effect(mut self, async_effect: Arc<AsyncEffectFn>) -> Self {
        self.async_effect = async_effect;
        self
    }

    /// Gracefully close pooled read-only connections, drain in-flight SQLite writes,
    /// truncate WAL files, and join the dedicated OS writer threads.
    pub async fn shutdown(&self) {
        self.readers.close().await;
        self.writer.shutdown().await;
        #[cfg(feature = "sqlite-dispatch")]
        if let Some(broker) = &self.dispatch_broker {
            broker.shutdown().await;
        }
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

    /// Returns a reference to the configured [`WardenClient`].
    pub fn warden(&self) -> &Arc<dyn WardenClient> {
        &self.warden
    }

    /// Attach a fail-closed [`MountedCapabilityBroker`] opened via `authenticated_dispatch::open`
    /// (`SqliteDispatchJournal::open_halted`) to enforce global kill-switch gating, durable
    /// `UNCERTAIN` reservations, and operator reconciliation.
    #[cfg(feature = "sqlite-dispatch")]
    pub fn with_dispatch_broker(mut self, broker: MountedCapabilityBroker) -> Self {
        self.dispatch_broker = Some(Arc::new(DispatchBrokerHandle::spawn(
            broker,
            DEFAULT_WRITER_QUEUE_CAPACITY,
        )));
        self
    }

    /// Query whether the attached SQLite dispatch kill switch is currently engaged (fail-closed).
    #[cfg(feature = "sqlite-dispatch")]
    pub fn is_kill_switch_engaged(&self) -> Result<bool, String> {
        let Some(broker) = &self.dispatch_broker else {
            return Ok(false);
        };
        let state =
            broker.call_blocking(|reply| DispatchBrokerCmd::GlobalKillSwitchState { reply })?;
        Ok(state.engaged)
    }

    /// Count signed receipt/checkpoint envelopes still pending mirror delivery to `PgWormGraph`.
    pub fn pending_mirror_count(&self) -> Result<usize, String> {
        self.readers
            .with_reader_sync(|store| store.pending_mirror_count())
    }

    fn lock_mmr_read(
        &self,
        lock_name: &'static str,
    ) -> Result<RwLockReadGuard<'_, MmrLog>, GovernedStageError> {
        lock_mmr_read(&self.mmr_snapshot, &self.mmr_corrupted, lock_name)
    }

    /// Snapshot counts of MMR leaves by kind (for audits and integration tests).
    pub fn mmr_counts(&self) -> MmrCounts {
        let Ok(mmr) = self.lock_mmr_read("mmr_counts.read") else {
            return MmrCounts::default();
        };
        MmrCounts {
            activation_events: mmr.count_kind(MmrLeafKind::ActivationEvent),
            executed_receipts: mmr.count_kind(MmrLeafKind::ExecutionReceiptExecuted),
            review_required_receipts: mmr.count_kind(MmrLeafKind::ExecutionReceiptReviewRequired),
            contested_blocked_receipts: mmr
                .count_kind(MmrLeafKind::ExecutionReceiptContestedBlocked),
            rejected_receipts: mmr.count_kind(MmrLeafKind::ExecutionReceiptRejected),
            contestation_records: mmr.count_kind(MmrLeafKind::ContestationRecord),
            correction_records: mmr.count_kind(MmrLeafKind::CorrectionRecord),
            resolution_records: mmr.count_kind(MmrLeafKind::ResolutionRecord),
        }
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a receipt.
    pub fn receipt_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let mmr = self.lock_mmr_read("receipt_snapshot.read").ok()?;
        mmr.receipt_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a contestation.
    pub fn contestation_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let mmr = self.lock_mmr_read("contestation_snapshot.read").ok()?;
        mmr.contestation_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a correction.
    pub fn correction_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let mmr = self.lock_mmr_read("correction_snapshot.read").ok()?;
        mmr.correction_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Snapshot the immutable `(leaf_index, canonical_bytes)` stored for a resolution.
    pub fn resolution_snapshot(&self, leaf_hash: &[u8; 32]) -> Option<(u64, Vec<u8>)> {
        let mmr = self.lock_mmr_read("resolution_snapshot.read").ok()?;
        mmr.resolution_evidence(leaf_hash)
            .map(|(idx, bytes)| (idx, bytes.to_vec()))
    }

    /// Generate an MMR inclusion proof for any existing leaf against the current frontier.
    pub fn prove_leaf(&self, leaf_index: u64) -> Result<Proof, String> {
        let mmr = self
            .lock_mmr_read("prove_leaf.read")
            .map_err(|_| "MMR_SNAPSHOT_POISONED: mmr_snapshot lock is poisoned".to_string())?;
        mmr.prove(leaf_index)
    }

    /// Check whether a single-use review approval nonce has been consumed in SQLite WAL.
    pub fn is_review_approval_consumed(&self, approval_id: &str) -> Result<bool, String> {
        let id = approval_id.to_string();
        self.readers
            .with_reader_sync(move |store| store.is_review_approval_consumed(&id))
    }

    /// Snapshot the current MMR `(root, leaf_count)`.
    pub fn mmr_root_and_count(&self) -> Result<([u8; 32], u64), String> {
        let mmr = self
            .lock_mmr_read("mmr_root_and_count.read")
            .map_err(|_| "MMR_SNAPSHOT_POISONED: mmr_snapshot lock is poisoned".to_string())?;
        Ok((mmr.root()?, mmr.leaf_count()))
    }

    /// Retorna `true` se a trava permanente *fail-closed* de corrupção do `mmr_snapshot`
    /// foi acionada após a detecção de envenenamento (`PoisonError`).
    pub fn is_mmr_corrupted_latched(&self) -> bool {
        self.mmr_corrupted.load(Ordering::Acquire)
    }

    /// Envenena o `RwLock` interno `mmr_snapshot` em uma thread dedicada apenas para testes
    /// de invariante *fail-closed*.
    #[doc(hidden)]
    pub fn poison_mmr_snapshot_lock_for_test(&self) {
        std::thread::scope(|s| {
            let _ = s
                .spawn(|| {
                    let _guard = self.mmr_snapshot.write().unwrap();
                    panic!("simulated poison on GovernedGatewayState mmr_snapshot");
                })
                .join();
        });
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
    let pending = state
        .readers
        .with_reader(|store| store.list_pending_mirror_envelopes(64))
        .await?;

    let mut summary = MirrorReplaySummary::default();
    for item in pending {
        summary.attempted += 1;
        let envelope: EvidenceEnvelope =
            arkhe_verify_core::from_json_str_strict(&item.envelope_json)
                .map_err(|e| format!("corrupted queued mirror envelope: {e}"))?;
        match mirror.append_verified(envelope).await {
            Ok(_) => {
                let now = (state.clock)();
                state
                    .writer
                    .call(|reply| GovernedWriterCmd::MarkMirrorMirrored {
                        seq: item.seq,
                        now,
                        reply,
                    })
                    .await
                    .map_err(|e| format!("mark mirror mirrored failed: {e:?}"))?;
                summary.mirrored += 1;
            }
            Err(err) => {
                state
                    .writer
                    .call(|reply| GovernedWriterCmd::RecordMirrorError {
                        seq: item.seq,
                        err,
                        reply,
                    })
                    .await
                    .map_err(|e| format!("record mirror error failed: {e:?}"))?;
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
///
/// Observes `shutdown_rx` cooperatively: any active replay pass finishes before
/// the worker exits.
pub fn spawn_mirror_replay_worker(
    state: Arc<GovernedGatewayState>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = interval.tick() => {
                    let _ = replay_pending_mirrors(&state).await;
                }
            }
        }
    })
}

fn enqueue_receipt_and_checkpoint_for_mirror(
    store: &mut SqliteActivationStore,
    receipt: &ExecutionReceipt,
    causal_parents: Vec<Digest32>,
    checkpoint: &MmrCheckpoint,
    now: i64,
) -> Result<(), String> {
    let receipt_env = receipt_to_evidence_envelope(receipt, causal_parents);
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
    #[serde(default)]
    pub agi_protocol_envelope: Option<arkhe_runtime_client::AgiProtocolDispatchEnvelope>,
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
    if !crate::http_auth::verify_bearer_token(headers, &state.token) {
        return Err(governed_error(
            StatusCode::UNAUTHORIZED,
            locale,
            "AUTH_REQUIRED",
            "http.error.AUTH_REQUIRED",
        ));
    }
    Ok(())
}

fn map_stage_error(err: ActorCallError<GovernedStageError>, locale: Locale) -> HttpApiError {
    match err {
        ActorCallError::Overloaded => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "GOVERNED_WRITER_OVERLOADED",
            "http.error.STORAGE_ERROR",
        ),
        ActorCallError::Closed => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "GOVERNED_STORE_UNAVAILABLE",
            "http.error.STORAGE_ERROR",
        ),
        ActorCallError::Inner(GovernedStageError::MmrPoisoned) => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "MMR_SNAPSHOT_POISONED",
            "http.error.GOVERNED_STORE_LOCK_POISONED",
        ),
        ActorCallError::Inner(GovernedStageError::MmrProve) => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "MMR_PROVE_FAILED",
            "http.error.MMR_PROVE_FAILED",
        ),
        ActorCallError::Inner(GovernedStageError::MmrCheckpoint) => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "MMR_CHECKPOINT_FAILED",
            "http.error.MMR_CHECKPOINT_FAILED",
        ),
        ActorCallError::Inner(GovernedStageError::MalformedAdmittedDigest) => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "MALFORMED_ADMITTED_DIGEST",
            "http.error.MALFORMED_ADMITTED_DIGEST",
        ),
        ActorCallError::Inner(GovernedStageError::AdmittedRecordMissing) => governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "ADMITTED_RECORD_MISSING",
            "http.error.ADMITTED_RECORD_MISSING",
        ),
        ActorCallError::Inner(GovernedStageError::Activation(
            ActivationError::ConcurrencyConflict { .. },
        )) => governed_decision_error(
            StatusCode::CONFLICT,
            locale,
            "CONCURRENCY_CONFLICT",
            "POLICY_CONCURRENCY_CONFLICT",
            "http.error.POLICY_CONCURRENCY_CONFLICT",
        ),
        ActorCallError::Inner(GovernedStageError::Activation(ActivationError::Storage(_))) => {
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )
        }
        ActorCallError::Inner(GovernedStageError::Activation(_)) => governed_decision_error(
            StatusCode::FORBIDDEN,
            locale,
            "REJECTED",
            "POLICY_ACTIVATION_REJECTED",
            "http.error.POLICY_ACTIVATION_REJECTED",
        ),
        ActorCallError::Inner(GovernedStageError::Contestation(ce)) => match ce {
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
        },
        ActorCallError::Inner(GovernedStageError::Correction(ce)) => match ce {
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
        },
        ActorCallError::Inner(GovernedStageError::Resolution(re)) => match re {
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
        },
        ActorCallError::Inner(GovernedStageError::Storage(detail)) => {
            tracing::warn!(detail = %detail, "governed gateway storage error");
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "STORAGE_ERROR",
                "STORAGE_ERROR",
                "http.error.STORAGE_ERROR",
            )
        }
    }
}

fn finalized_payload_to_response(
    payload: FinalizedExecutionPayload,
) -> (StatusCode, GovernedExecuteResponse) {
    let mut reason = None;
    let mut action_digest = None;
    let mut policy_digest = None;
    let mut activation_event_digest = None;
    let mut contested_receipt_digest = None;
    let mut contestation_digest = None;

    let (status, decision) = match &payload.outcome.receipt.outcome {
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

    let body = GovernedExecuteResponse {
        decision: decision.into(),
        reason,
        action_digest,
        policy_digest,
        activation_event_digest,
        contested_receipt_digest,
        contestation_digest,
        output_hex: payload.outcome.output.map(hex::encode),
        receipt: payload.outcome.receipt,
        receipt_proof: payload.receipt_proof,
        activation_leaf_hex: payload.activation_leaf_hex,
        activation_proof: payload.activation_proof,
        checkpoint: payload.checkpoint,
    };
    (status, body)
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
    let policy_trust = state.policy_trust.clone();
    let activated = state
        .writer
        .call(|reply| GovernedWriterCmd::ActivateBundle {
            bundle: req.bundle,
            candidate_bytes,
            policy_trust,
            now,
            reply,
        })
        .await
        .map_err(|err| map_stage_error(err, locale))?;

    let event_digest = format!("blake3:{}", activated.event.object_digest().to_hex());
    Ok((
        StatusCode::OK,
        Json(json!({
            "decision": "ACTIVATED",
            "policy_id": activated.active.policy_id,
            "version": activated.active.version,
            "candidate_digest": activated.active.candidate_digest,
            "event_digest": event_digest,
        })),
    ))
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
    let causal_parents = context_refs.clone();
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

    // Verificação fail-closed do AgiProtocolDispatchEnvelope (P8 -> P7-HLC -> P6) antes de qualquer efeito.
    match req.agi_protocol_envelope.as_ref() {
        Some(envelope) => {
            let observed_physical_ms = u64::try_from(now).unwrap_or(0).saturating_mul(1_000);
            let verified = state.agi_protocol_verifier.verify_chain_for_actor(
                envelope,
                observed_physical_ms,
                &state.actor,
            );
            if let Err(err) = verified {
                return Err(governed_error(
                    StatusCode::FORBIDDEN,
                    locale,
                    err.code().as_str(),
                    "http.error.AUTHORIZATION_REJECTED",
                )
                .with_field("reason", Value::String(err.to_string())));
            }
        }
        None if arkhe_kernel::classify(&intent.intent_type)
            == arkhe_kernel::Classification::Protected =>
        {
            return Err(governed_error(
                StatusCode::FORBIDDEN,
                locale,
                arkhe_runtime_client::AgiProtocolRejectionCode::UnverifiedIdentityScope.as_str(),
                "http.error.AUTHORIZATION_REJECTED",
            )
            .with_field(
                "reason",
                Value::String(
                    "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: GovernedGateway exige AgiProtocolDispatchEnvelope verificado (P8->P7-HLC->P6) para efeito protegido"
                        .into(),
                ),
            ));
        }
        None => {}
    }

    // Fail-closed global kill-switch check before consuming approvals or executing effects.
    #[cfg(feature = "sqlite-dispatch")]
    if let Some(broker) = &state.dispatch_broker {
        let ks_check = broker
            .call(|reply| DispatchBrokerCmd::CheckGlobalKillSwitch { reply })
            .await;
        match ks_check {
            Ok(()) => {}
            Err(ActorCallError::Overloaded | ActorCallError::Closed) => {
                return Err(governed_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    locale,
                    "DISPATCH_BROKER_UNAVAILABLE",
                    "http.error.DISPATCH_BROKER_UNAVAILABLE",
                ));
            }
            Err(ActorCallError::Inner(ks_reason)) => {
                let mut receipt = ExecutionReceipt {
                    schema: EXECUTION_RECEIPT_SCHEMA.into(),
                    policy_id: req.policy_id.clone(),
                    policy_version: None,
                    policy_bundle_digest: None,
                    active_candidate_digest: None,
                    activation_event_digest: None,
                    intent_digest: format!("blake3:{}", intent.digest().to_hex()),
                    action_input_digest: format!("blake3:{}", intent.parameters_digest.to_hex()),
                    outcome: ReceiptOutcome::Rejected {
                        reason: ks_reason.clone(),
                    },
                    executed_at: now,
                    signer_key_id: state.receipt_key_id.clone(),
                    signature_hex: String::new(),
                };
                receipt.sign(&state.receipt_signer);
                let (receipt, receipt_proof, checkpoint) = state
                    .writer
                    .call(|reply| GovernedWriterCmd::RecordKillSwitchRejection {
                        receipt,
                        target: intent.target,
                        causal_parents: causal_parents.clone(),
                        now,
                        checkpoint_key_id: state.checkpoint_key_id.clone(),
                        checkpoint_signer: state.checkpoint_signer.clone(),
                        reply,
                    })
                    .await
                    .map_err(|err| map_stage_error(err, locale))?;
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
    }

    let causal_context_refs = intent.context_refs.clone();

    // Fail-closed Warden W1 check (`check_grant`) before Phase 1 (`PrepareExecution`),
    // dispatch reservation, or executing `(state.async_effect)`.
    let warden_action = format!("{:?}", intent.intent_type);
    let warden_req = CheckGrantRequest {
        grant_id: canonical_grant_id(&intent.requested_by, &warden_action, &req.policy_id),
        principal: intent.requested_by.clone(),
        action: warden_action,
        scope: req.policy_id.clone(),
        now_unix: now,
    };
    match state.warden().check_grant(&warden_req).await {
        Ok(GrantCheckDecision::Allow { .. }) => {}
        Ok(GrantCheckDecision::Deny { reason, detail, .. }) => {
            return Err(governed_decision_error(
                StatusCode::FORBIDDEN,
                locale,
                "DENIED",
                "WARDEN_DENIED",
                "http.error.CAPABILITY_GATE_DENIED",
            )
            .with_field(
                "reason",
                Value::String(format!(
                    "FAIL_CLOSED: arkhe-warden denied W1 ({reason:?}): {detail}"
                )),
            ));
        }
        Err(err) => {
            return Err(governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DENIED",
                "WARDEN_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
            .with_field(
                "reason",
                Value::String(format!("FAIL_CLOSED: arkhe-warden IPC unavailable: {err}")),
            ));
        }
    }

    // Fail-closed causal proof check before Phase 1 and executing `(state.async_effect)`.
    if causal_context_refs.is_empty() {
        return Err(governed_decision_error(
            StatusCode::FORBIDDEN,
            locale,
            "DENIED",
            "MISSING_CAUSAL_PROOF",
            "http.error.EVIDENCE_NOT_FOUND",
        )
        .with_field(
            "reason",
            Value::String(
                "FAIL_CLOSED: causal proof (non-empty context_refs) is required before executing external effect"
                    .into(),
            ),
        ));
    }
    for parent in &causal_context_refs {
        let in_reader = state.evidence_reader.get(*parent).await.map_err(|err| {
            governed_decision_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DENIED",
                "EVIDENCE_STORE_UNAVAILABLE",
                "http.error.EVIDENCE_STORE_UNAVAILABLE",
            )
            .with_field(
                "reason",
                Value::String(format!(
                    "FAIL_CLOSED: causal proof store unavailable: {err}"
                )),
            )
        })?;
        if in_reader.is_none() && state.receipt_snapshot(&parent.0).is_none() {
            return Err(governed_decision_error(
                StatusCode::FORBIDDEN,
                locale,
                "DENIED",
                "MISSING_CAUSAL_PROOF",
                "http.error.EVIDENCE_NOT_FOUND",
            )
            .with_field(
                "reason",
                Value::String(format!(
                    "FAIL_CLOSED: causal parent blake3:{} not found in evidence store or MMR",
                    parent.to_hex()
                )),
            ));
        }
    }

    // Phase 1: Validate policy, containment gate, contestations, and review approval on writer actor.
    let prepared = state
        .writer
        .call(|reply| GovernedWriterCmd::PrepareExecution {
            policy_id: req.policy_id.clone(),
            intent: intent.clone(),
            action_input: action_input.clone(),
            approval: req.approval,
            policy_trust: state.policy_trust.clone(),
            reviewer_trust: state.reviewer_trust.clone(),
            receipt_key_id: state.receipt_key_id.clone(),
            receipt_signer: state.receipt_signer.clone(),
            checkpoint_key_id: state.checkpoint_key_id.clone(),
            checkpoint_signer: state.checkpoint_signer.clone(),
            now,
            reply,
        })
        .await
        .map_err(|err| map_stage_error(err, locale))?;

    let payload = match prepared {
        PrepareExecutionResult::Immediate(payload) => payload,
        PrepareExecutionResult::Ready(ctx) => {
            // External effect runs strictly OUTSIDE both SQLite writer actors.
            let effect_output: Vec<u8> = {
                #[cfg(feature = "sqlite-dispatch")]
                if let Some(broker) = &state.dispatch_broker {
                    let mut binding_bytes = Vec::with_capacity(64);
                    binding_bytes.extend_from_slice(&intent.digest().0);
                    binding_bytes.extend_from_slice(&intent.parameters_digest.0);
                    let binding =
                        Digest32::blake3(b"AKG:GOVERNED:DISPATCH:BINDING:v1\0", &binding_bytes);
                    let op_id = intent.operation_id();
                    let op_hex = op_id.to_hex();

                    let reservation = broker
                        .call(|reply| DispatchBrokerCmd::ReserveDispatch {
                            caller: intent.requested_by.clone(),
                            op_id,
                            binding,
                            reply,
                        })
                        .await;
                    match reservation {
                        Ok(Reservation::Replay(receipt)) => receipt,
                        Ok(Reservation::Uncertain) => {
                            return Err(governed_decision_error(
                                StatusCode::CONFLICT,
                                locale,
                                "UNCERTAIN",
                                "DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                                "http.error.DISPATCH_UNCERTAIN_RECONCILIATION_REQUIRED",
                            )
                            .with_field("operation_id", Value::String(op_hex)));
                        }
                        Err(ActorCallError::Overloaded | ActorCallError::Closed) => {
                            return Err(governed_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                locale,
                                "DISPATCH_BROKER_UNAVAILABLE",
                                "http.error.DISPATCH_BROKER_UNAVAILABLE",
                            ));
                        }
                        Err(ActorCallError::Inner(_)) => {
                            return Err(governed_decision_error(
                                StatusCode::CONFLICT,
                                locale,
                                "DISPATCH_CONFLICT",
                                "DISPATCH_CONFLICT",
                                "http.error.DISPATCH_CONFLICT",
                            ));
                        }
                        Ok(Reservation::Acquired) => {
                            let output =
                                match (state.async_effect)(intent.clone(), action_input).await {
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
                            broker
                                .call(|reply| DispatchBrokerCmd::CompleteDispatch {
                                    caller: intent.requested_by.clone(),
                                    op_id,
                                    binding,
                                    output: output.clone(),
                                    reply,
                                })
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
                            output
                        }
                    }
                } else {
                    (state.async_effect)(intent, action_input)
                        .await
                        .map_err(|_| {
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
                    (state.async_effect)(intent, action_input)
                        .await
                        .map_err(|_| {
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

            // Phase 2: Sign receipt, append to MMR, and enqueue mirror envelopes on writer actor.
            state
                .writer
                .call(|reply| GovernedWriterCmd::FinalizeExecution {
                    prepared: ctx,
                    effect_output,
                    causal_parents,
                    receipt_key_id: state.receipt_key_id.clone(),
                    receipt_signer: state.receipt_signer.clone(),
                    checkpoint_key_id: state.checkpoint_key_id.clone(),
                    checkpoint_signer: state.checkpoint_signer.clone(),
                    now,
                    reply,
                })
                .await
                .map_err(|err| map_stage_error(err, locale))?
        }
    };

    let (status, body) = finalized_payload_to_response(payload);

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

    let contestation = req.contestation.clone();
    let payload = state
        .writer
        .call(|reply| GovernedWriterCmd::AdmitContestation {
            contestation,
            contester_trust: state.contester_trust.clone(),
            now,
            checkpoint_key_id: state.checkpoint_key_id.clone(),
            checkpoint_signer: state.checkpoint_signer.clone(),
            reply,
        })
        .await
        .map_err(|err| map_stage_error(err, locale))?;

    Ok((
        StatusCode::OK,
        Json(ContestReceiptResponse {
            decision: "CONTESTED".into(),
            contestation_leaf_index: payload.contestation_leaf_index,
            original_receipt_leaf_index: payload.original_receipt_leaf_index,
            original_receipt_bytes_hex: hex::encode(payload.original_receipt_bytes),
            original_receipt_digest: req.contestation.receipt_digest.clone(),
            original_receipt_proof: payload.original_receipt_proof,
            contestation: req.contestation,
            contestation_proof: payload.contestation_proof,
            checkpoint: payload.checkpoint,
        }),
    ))
}

async fn governed_correct(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<CorrectReceiptRequest>,
) -> Result<(StatusCode, Json<CorrectReceiptResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();

    let correction = req.correction.clone();
    let payload = state
        .writer
        .call(|reply| GovernedWriterCmd::AdmitCorrection {
            correction,
            corrector_trust: state.corrector_trust.clone(),
            now,
            checkpoint_key_id: state.checkpoint_key_id.clone(),
            checkpoint_signer: state.checkpoint_signer.clone(),
            reply,
        })
        .await
        .map_err(|err| map_stage_error(err, locale))?;

    Ok((
        StatusCode::OK,
        Json(CorrectReceiptResponse {
            decision: "CORRECTED".into(),
            correction_leaf_index: payload.correction_leaf_index,
            contestation_leaf_index: payload.contestation_leaf_index,
            original_receipt_leaf_index: payload.original_receipt_leaf_index,
            original_receipt_bytes_hex: hex::encode(payload.original_receipt_bytes),
            contestation_bytes_hex: hex::encode(payload.contestation_bytes),
            original_receipt_proof: payload.original_receipt_proof,
            contestation_proof: payload.contestation_proof,
            correction: req.correction,
            correction_proof: payload.correction_proof,
            checkpoint: payload.checkpoint,
        }),
    ))
}

async fn governed_resolve(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<ResolveReceiptRequest>,
) -> Result<(StatusCode, Json<ResolveReceiptResponse>), HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();

    let resolution = req.resolution.clone();
    let payload = state
        .writer
        .call(|reply| GovernedWriterCmd::AdmitResolution {
            resolution,
            resolver_trust: state.resolver_trust.clone(),
            contester_trust: state.contester_trust.clone(),
            corrector_trust: state.corrector_trust.clone(),
            now,
            checkpoint_key_id: state.checkpoint_key_id.clone(),
            checkpoint_signer: state.checkpoint_signer.clone(),
            reply,
        })
        .await
        .map_err(|err| map_stage_error(err, locale))?;

    let decision = match req.resolution.outcome {
        ResolutionOutcome::ResolvedWithSupersession | ResolutionOutcome::ContestationDismissed => {
            "RESOLVED"
        }
        ResolutionOutcome::ContestationUpheld => "UPHELD",
    };

    Ok((
        StatusCode::OK,
        Json(ResolveReceiptResponse {
            decision: decision.into(),
            outcome: req.resolution.outcome,
            resolution_leaf_index: payload.resolution_leaf_index,
            contestation_leaf_index: payload.contestation_leaf_index,
            original_receipt_leaf_index: payload.original_receipt_leaf_index,
            correction_leaf_index: payload.correction_leaf_index,
            original_receipt_bytes_hex: hex::encode(payload.original_receipt_bytes),
            contestation_bytes_hex: hex::encode(payload.contestation_bytes),
            correction_bytes_hex: payload.correction_bytes_hex,
            original_receipt_proof: payload.original_receipt_proof,
            contestation_proof: payload.contestation_proof,
            correction_proof: payload.correction_proof,
            resolution: req.resolution,
            resolution_proof: payload.resolution_proof,
            checkpoint: payload.checkpoint,
        }),
    ))
}

async fn governed_checkpoint(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<MmrCheckpoint>, HttpApiError> {
    let locale = resolve_locale(&headers);
    authenticate(&headers, &state, locale)?;
    let now = (state.clock)();
    let mmr = state
        .lock_mmr_read("governed_checkpoint.read")
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MMR_SNAPSHOT_POISONED",
                "http.error.GOVERNED_STORE_LOCK_POISONED",
            )
        })?;
    let cp = mmr
        .sign_checkpoint(now, &state.checkpoint_key_id, &state.checkpoint_signer)
        .map_err(|_| {
            governed_error(
                StatusCode::NOT_FOUND,
                locale,
                "NO_CHECKPOINT_AVAILABLE",
                "http.error.NO_CHECKPOINT_AVAILABLE",
            )
        })?;
    Ok(Json(cp))
}

#[cfg(feature = "sqlite-dispatch")]
fn authenticate_operator(
    headers: &HeaderMap,
    state: &GovernedGatewayState,
    locale: Locale,
) -> Result<AuthenticatedOperator, HttpApiError> {
    if !crate::http_auth::verify_bearer_token(headers, &state.operator_token) {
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
    let Some(broker) = &state.dispatch_broker else {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    };
    let (ks, audit_entries) = broker
        .call(|reply| DispatchBrokerCmd::GlobalKillSwitchStateAndAuditCount { reply })
        .await
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
        })?;
    Ok(Json(json!({
        "kill_switch": ks,
        "audit_entries": audit_entries,
    })))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_kill_switch_disengage(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
    Json(req): Json<KillSwitchToggleRequest>,
) -> Result<Json<GlobalKillSwitchState>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let operator = authenticate_operator(&headers, &state, locale)?;
    let Some(broker) = &state.dispatch_broker else {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    };
    let now_ns = (state.clock)().saturating_mul(1_000_000_000);
    let next = broker
        .call(|reply| DispatchBrokerCmd::DisengageKillSwitch {
            operator,
            reason: req.reason,
            now_ns,
            reply,
        })
        .await
        .map_err(|err| match err {
            ActorCallError::Overloaded | ActorCallError::Closed => governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            ),
            ActorCallError::Inner(_) => governed_error(
                StatusCode::BAD_REQUEST,
                locale,
                "DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                "http.error.DISPATCH_KILL_SWITCH_UPDATE_FAILED",
            ),
        })?;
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
    let Some(broker) = &state.dispatch_broker else {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    };
    let now_ns = (state.clock)().saturating_mul(1_000_000_000);
    let next = broker
        .call(|reply| DispatchBrokerCmd::EngageKillSwitch {
            operator,
            reason: req.reason,
            now_ns,
            reply,
        })
        .await
        .map_err(|err| match err {
            ActorCallError::Overloaded | ActorCallError::Closed => governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            ),
            ActorCallError::Inner(_) => governed_error(
                StatusCode::BAD_REQUEST,
                locale,
                "DISPATCH_KILL_SWITCH_UPDATE_FAILED",
                "http.error.DISPATCH_KILL_SWITCH_UPDATE_FAILED",
            ),
        })?;
    Ok(Json(next))
}

#[cfg(feature = "sqlite-dispatch")]
async fn admin_list_uncertain(
    State(state): State<Arc<GovernedGatewayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let _operator = authenticate_operator(&headers, &state, locale)?;
    let Some(broker) = &state.dispatch_broker else {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    };
    let rows = broker
        .call(|reply| DispatchBrokerCmd::ListUncertain { reply })
        .await
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            )
        })?;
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
    let Some(broker) = &state.dispatch_broker else {
        return Err(governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "DISPATCH_BROKER_NOT_MOUNTED",
            "http.error.DISPATCH_BROKER_NOT_MOUNTED",
        ));
    };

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
    if operation == Digest32::ZERO {
        return Err(governed_error(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_OPERATION_HEX",
            "http.error.INVALID_OPERATION_HEX",
        ));
    }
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

    let reconciled = broker
        .call(|reply| DispatchBrokerCmd::ReconcileUncertainVerdict {
            caller: req.verdict.caller.clone(),
            operation,
            binding,
            verdict_kind,
            operator,
            resolution_digest,
            resolution_json: resolution_json.clone(),
            receipt_bytes,
            reconciled_at: req.verdict.reconciled_at,
            reply,
        })
        .await
        .map_err(|err| match err {
            ActorCallError::Overloaded | ActorCallError::Closed => governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "DISPATCH_BROKER_UNAVAILABLE",
                "http.error.DISPATCH_BROKER_UNAVAILABLE",
            ),
            ActorCallError::Inner(e) => {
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
            }
        })?;

    // Enqueue reconciliation evidence envelope into durable SQLite mirror outbox.
    let now = (state.clock)();
    let mut env = EvidenceEnvelope {
        record_hash: Digest32::ZERO,
        kind: "governed-dispatch-reconciliation".into(),
        subject: operation,
        payload_digest: resolution_digest,
        policy_digest: None,
        causal_parents: vec![operation],
    };
    env.record_hash = arkhe_wormgraph::WormGraph::compute_record_hash(&env);
    let env_json = serde_json::to_string(&env).map_err(|_| {
        governed_error(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "RECONCILIATION_SERIALIZE_FAILED",
            "http.error.RECONCILIATION_SERIALIZE_FAILED",
        )
    })?;
    state
        .writer
        .call(|reply| GovernedWriterCmd::EnqueueMirrorEnvelope {
            record_hash: env.record_hash.0,
            kind: env.kind.clone(),
            env_json,
            payload_json: resolution_json,
            now,
            reply,
        })
        .await
        .map_err(|_| {
            governed_error(
                StatusCode::SERVICE_UNAVAILABLE,
                locale,
                "MIRROR_OUTBOX_ENQUEUE_FAILED",
                "http.error.MIRROR_OUTBOX_ENQUEUE_FAILED",
            )
        })?;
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
    /// Época monotônica de revogação declarada no snapshot do Trust Registry v2.
    #[serde(default)]
    pub revocation_epoch: Option<u64>,
    /// Piso monotônico mínimo de `revocation_epoch` exigido localmente.
    #[serde(default)]
    pub min_revocation_epoch: Option<u64>,
    /// TTL máximo de frescor do snapshot de confiança em segundos.
    #[serde(default)]
    pub snapshot_ttl_seconds: Option<u64>,
    /// Instante UNIX (segundos) de captura/emissão do snapshot de confiança.
    #[serde(default, alias = "snapshot_issued_at")]
    pub snapshot_fetched_at: Option<i64>,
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
fn decode_trust_anchor_entries(
    entries: &[TrustAnchorEntry],
    label: &str,
) -> Result<Vec<crate::policy::TrustStoreAnchorInput>, String> {
    entries
        .iter()
        .map(|entry| {
            let public_key = crate::policy::decode_hex_verifying_key(
                &entry.key_id,
                &entry.public_key_hex,
                label,
            )?;
            Ok(crate::policy::TrustStoreAnchorInput {
                key_id: entry.key_id.clone(),
                public_key,
            })
        })
        .collect()
}

#[cfg(feature = "sqlite-dispatch")]
fn decode_signing_key(hex_str: &str, label: &str) -> Result<SigningKey, String> {
    let bytes: [u8; 32] = hex::decode(hex_str)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{label} must be 64 hex characters"))?;
    Ok(SigningKey::from_bytes(&bytes))
}

/// Constrói e monta o gateway SQLite governado a partir de [`GovernedMountConfig`]
/// aplicando as opções de frescor de [`TrustStore`](arkhe_governance::policy_bundle::TrustStore).
#[cfg(feature = "sqlite-dispatch")]
pub fn build_mounted_router_with_options(
    cfg: &GovernedMountConfig,
    evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
    evidence_reader: Arc<dyn EvidenceReader>,
    warden: Arc<dyn WardenClient>,
    trust_options: crate::policy::TrustStoreLoadOptions,
) -> Result<(Arc<GovernedGatewayState>, Router), String> {
    let trust_raw = std::fs::read_to_string(&cfg.trust_store_path).map_err(|e| {
        format!(
            "failed to read ARKHE_GOVERNED_TRUST_STORE {}: {e}",
            cfg.trust_store_path.display()
        )
    })?;
    let trust_cfg: GovernedTrustStoreConfig = arkhe_verify_core::from_json_str_strict(&trust_raw)
        .map_err(|e| {
        format!(
            "invalid ARKHE_GOVERNED_TRUST_STORE {}: {e}",
            cfg.trust_store_path.display()
        )
    })?;
    let freshness = crate::policy::TrustStoreFreshness {
        revocation_epoch: trust_cfg.revocation_epoch,
        min_revocation_epoch: trust_cfg.min_revocation_epoch,
        snapshot_ttl_seconds: trust_cfg.snapshot_ttl_seconds,
        snapshot_fetched_at: trust_cfg.snapshot_fetched_at,
    };
    let required_opts = trust_options.with_allow_empty(false);
    let optional_opts = trust_options.with_allow_empty(true);

    let policy_trust = crate::policy::build_trust_store_from_anchors(
        "policy_trust",
        decode_trust_anchor_entries(&trust_cfg.policy_trust, "policy_trust")?,
        freshness,
        required_opts,
    )?;
    let operator_trust = crate::policy::build_trust_store_from_anchors(
        "operator_trust",
        decode_trust_anchor_entries(&trust_cfg.operator_trust, "operator_trust")?,
        freshness,
        required_opts,
    )?;
    let reviewer_trust = crate::policy::build_trust_store_from_anchors(
        "reviewer_trust",
        decode_trust_anchor_entries(&trust_cfg.reviewer_trust, "reviewer_trust")?,
        freshness,
        optional_opts,
    )?;
    let contester_trust = crate::policy::build_trust_store_from_anchors(
        "contester_trust",
        decode_trust_anchor_entries(&trust_cfg.contester_trust, "contester_trust")?,
        freshness,
        optional_opts,
    )?;
    let corrector_trust = crate::policy::build_trust_store_from_anchors(
        "corrector_trust",
        decode_trust_anchor_entries(&trust_cfg.corrector_trust, "corrector_trust")?,
        freshness,
        optional_opts,
    )?;
    let resolver_trust = crate::policy::build_trust_store_from_anchors(
        "resolver_trust",
        decode_trust_anchor_entries(&trust_cfg.resolver_trust, "resolver_trust")?,
        freshness,
        optional_opts,
    )?;

    let keys_raw = std::fs::read_to_string(&cfg.signing_keys_path).map_err(|e| {
        format!(
            "failed to read ARKHE_GOVERNED_SIGNING_KEYS {}: {e}",
            cfg.signing_keys_path.display()
        )
    })?;
    let keys_cfg: GovernedSigningKeysConfig = arkhe_verify_core::from_json_str_strict(&keys_raw)
        .map_err(|e| {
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
        let executor = Arc::clone(&executor_for_effect);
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
            executor
                .execute_with_agi_metrics_async(&intent, &input, &agi_metrics)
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
        evidence_reader,
        warden,
    )
    .with_async_effect(async_effect)
    .with_contester_trust(contester_trust)
    .with_corrector_trust(corrector_trust)
    .with_resolver_trust(resolver_trust)
    .with_operator_trust(operator_trust)
    .with_operator_credentials(cfg.operator_token.clone(), cfg.operator_id.clone())
    .with_agi_protocol_verifier(Arc::new(
        arkhe_runtime_client::StatefulAgiProtocolVerifier::new(),
    ))
    .with_dispatch_broker(broker);

    if let Some(mirror) = evidence_mirror {
        state = state.with_evidence_mirror(mirror);
    }

    let state = Arc::new(state);
    let app = router(Arc::clone(&state));
    Ok((state, app))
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
    evidence_reader: Arc<dyn EvidenceReader>,
    warden: Arc<dyn WardenClient>,
) -> Result<(Arc<GovernedGatewayState>, Router), String> {
    let trust_options = crate::policy::TrustStoreLoadOptions::compat_from_env()?;
    build_mounted_router_with_options(cfg, evidence_mirror, evidence_reader, warden, trust_options)
}

/// Mount `/v1/governed/*` and `/v1/policies/activate` from operator environment variables.
///
/// Returns `Ok(None)` when none of the four required variables (`ARKHE_GOVERNED_ACTIVATION_DB`,
/// `ARKHE_GOVERNED_DISPATCH_DB`, `ARKHE_GOVERNED_TRUST_STORE`, `ARKHE_GOVERNED_SIGNING_KEYS`)
/// are set, and fails closed if only a subset is configured, `ARKHE_WARDEN_SOCKET` is absent,
/// or validation fails.
#[cfg(feature = "sqlite-dispatch")]
pub fn build_router_from_env(
    fallback_token: &str,
    actor: &str,
    evidence_mirror: Option<Arc<dyn EvidenceCommitter>>,
    evidence_reader: Arc<dyn EvidenceReader>,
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
            let warden_socket = env_opt(arkhe_kernel::warden_client::WARDEN_SOCKET_ENV)
                .map(PathBuf::from)
                .ok_or_else(|| {
                    format!(
                        "FAIL_CLOSED: {} must be set to mount /v1/governed/*",
                        arkhe_kernel::warden_client::WARDEN_SOCKET_ENV
                    )
                })?;
            let timeout_ms = env_opt(arkhe_kernel::warden_client::WARDEN_TIMEOUT_MS_ENV)
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&ms| ms > 0)
                .unwrap_or(arkhe_kernel::warden_client::DEFAULT_WARDEN_IPC_TIMEOUT_MS);
            let warden: Arc<dyn WardenClient> = Arc::new(UnixSocketWardenClient::new(
                warden_socket,
                Duration::from_millis(timeout_ms),
            ));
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
            let trust_options = crate::policy::TrustStoreLoadOptions::production_from_env()?;
            build_mounted_router_with_options(
                &cfg,
                evidence_mirror,
                evidence_reader,
                warden,
                trust_options,
            )
            .map(Some)
        }
        _ => Err(
            "ARKHE_GOVERNED_ACTIVATION_DB, ARKHE_GOVERNED_DISPATCH_DB, ARKHE_GOVERNED_TRUST_STORE, and ARKHE_GOVERNED_SIGNING_KEYS must all be set together to mount /v1/governed/*"
                .to_string(),
        ),
    }
}

#[cfg(all(test, feature = "sqlite-dispatch"))]
mod tests {
    use super::*;
    use crate::governed_executor::{
        AllowlistedCapabilitiesConfig, AllowlistedCapabilityEntry, CapabilityTarget,
    };
    use arkhe_governance::activation::{candidate_digest, Proposal, TargetKind, PROPOSAL_SCHEMA};
    use arkhe_governance::policy_bundle::{sign_policy_bundle, PolicyPayload};
    use arkhe_kernel::governed_execution::{ActivePolicyDocument, ACTIVE_POLICY_SCHEMA};
    use arkhe_runtime_client::agi_protocol::{
        build_scoped_dispatch_envelope, AgiProtocolRejectionCode,
    };
    use arkhe_warden::{
        CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
        RevokedGrantRecord, SignedWardenOrder, WardenError, WardenHaltState,
    };
    use arkhe_wormgraph::WormGraph;
    use async_trait::async_trait;
    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use tower::ServiceExt;

    struct AllowAllTestWarden;

    #[async_trait]
    impl WardenClient for AllowAllTestWarden {
        async fn check_grant(
            &self,
            request: &CheckGrantRequest,
        ) -> Result<GrantCheckDecision, WardenError> {
            Ok(GrantCheckDecision::Allow {
                epoch: 1,
                checked_at_unix: request.now_unix,
            })
        }

        async fn revoke_grant(
            &self,
            _grant_id: &str,
            _principal: &str,
            _reason: &str,
        ) -> Result<RevokedGrantRecord, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn reset_with_signed_order(
            &self,
            _signed_order: &SignedWardenOrder,
        ) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn record_outcome(
            &self,
            _order_id: &str,
            _target_address: &str,
            _outcome: KillHookOutcome,
            _detail: &str,
        ) -> Result<OutcomeReportRecord, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bound(
            &self,
            _order_id: &str,
            _target_address: &str,
            _age_ms: u64,
        ) -> Result<(), WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn status(&self) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn health(&self) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }
    }

    #[tokio::test]
    async fn mounted_router_rejects_missing_or_mismatched_actor_agi_protocol_envelope() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-gov-agi-actor-bind-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let policy_signer = SigningKey::from_bytes(&[11u8; 32]);
        let reviewer_signer = SigningKey::from_bytes(&[12u8; 32]);
        let operator_signer = SigningKey::from_bytes(&[13u8; 32]);
        let receipt_signer = SigningKey::from_bytes(&[14u8; 32]);
        let checkpoint_signer = SigningKey::from_bytes(&[15u8; 32]);

        let trust_path = dir.join("trust_store.json");
        let keys_path = dir.join("signing_keys.json");
        let caps_path = dir.join("capabilities.json");

        let trust_cfg = GovernedTrustStoreConfig {
            policy_trust: vec![TrustAnchorEntry {
                key_id: "pol-k1".into(),
                public_key_hex: hex::encode(policy_signer.verifying_key().to_bytes()),
            }],
            reviewer_trust: vec![TrustAnchorEntry {
                key_id: "rev-k1".into(),
                public_key_hex: hex::encode(reviewer_signer.verifying_key().to_bytes()),
            }],
            operator_trust: vec![TrustAnchorEntry {
                key_id: "op-k1".into(),
                public_key_hex: hex::encode(operator_signer.verifying_key().to_bytes()),
            }],
            contester_trust: vec![],
            corrector_trust: vec![],
            resolver_trust: vec![],
            ..Default::default()
        };
        std::fs::write(&trust_path, serde_json::to_vec_pretty(&trust_cfg).unwrap()).unwrap();

        let keys_cfg = GovernedSigningKeysConfig {
            receipt_key_id: "rcpt-k1".into(),
            receipt_signing_key_hex: hex::encode(receipt_signer.to_bytes()),
            checkpoint_key_id: "ckpt-k1".into(),
            checkpoint_signing_key_hex: hex::encode(checkpoint_signer.to_bytes()),
        };
        std::fs::write(&keys_path, serde_json::to_vec_pretty(&keys_cfg).unwrap()).unwrap();

        let caps = AllowlistedCapabilitiesConfig {
            capabilities: vec![AllowlistedCapabilityEntry {
                intent_type: WorkIntentType::Publish,
                target: CapabilityTarget::LocalEcho,
            }],
        };
        std::fs::write(&caps_path, serde_json::to_vec_pretty(&caps).unwrap()).unwrap();

        let token = "0123456789abcdef0123456789abcdef";
        let cfg = GovernedMountConfig {
            activation_db_path: dir.join("activation.sqlite"),
            dispatch_db_path: dir.join("dispatch.sqlite"),
            trust_store_path: trust_path,
            signing_keys_path: keys_path,
            capabilities_path: Some(caps_path),
            token: token.into(),
            actor: "agent-prod".into(),
            operator_token: token.into(),
            operator_id: "operator:oncall-1".into(),
        };

        let worm = Arc::new(WormGraph::new());
        let (state, app) = build_mounted_router_with_options(
            &cfg,
            None,
            worm as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
            crate::policy::TrustStoreLoadOptions::compat(),
        )
        .expect("build_mounted_router_with_options deve montar com verificador AGI obrigatório");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let now_ms = (now as u64) * 1_000;
        let target_hex = Digest32::blake3(b"TEST:GOV:AGI:TARGET\0", b"prod-api").to_hex();

        let post_exec = |req: &GovernedExecuteRequest| {
            let app = app.clone();
            let body = serde_json::to_vec(req).unwrap();
            async move {
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri("/v1/governed/execute")
                            .header("authorization", format!("Bearer {token}"))
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
                let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
                (status, val)
            }
        };

        // 1. Efeito protegido SEM agi_protocol_envelope deve ser rejeitado fail-closed (403 UNVERIFIED_IDENTITY_SCOPE).
        let req_missing = GovernedExecuteRequest {
            policy_id: "pol-prod-v1".into(),
            intent_type: WorkIntentType::Publish,
            target_hex: target_hex.clone(),
            request_key: "req-missing-env".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"payload-1"),
            context_refs_hex: vec![],
            approval: None,
            agi_protocol_envelope: None,
        };
        let (status, body) = post_exec(&req_missing).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body["code"],
            json!(AgiProtocolRejectionCode::UnverifiedIdentityScope.as_str())
        );

        // 2. Envelope de outro agente (personificação cross-agent) -> 403 ACTOR_IDENTITY_MISMATCH.
        let impersonated_env = build_scoped_dispatch_envelope(
            "agent-impersonator",
            "auth-dec-gov-01",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            1,
            2,
        );
        let req_mismatch = GovernedExecuteRequest {
            policy_id: "pol-prod-v1".into(),
            intent_type: WorkIntentType::Publish,
            target_hex: target_hex.clone(),
            request_key: "req-mismatch-env".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"payload-2"),
            context_refs_hex: vec![],
            approval: None,
            agi_protocol_envelope: Some(impersonated_env),
        };
        let (status, body) = post_exec(&req_mismatch).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body["code"],
            json!(AgiProtocolRejectionCode::ActorIdentityMismatch.as_str())
        );
        assert_eq!(
            state.agi_protocol_verifier.last_causal_hlc("tenant-prod"),
            None,
            "rejeição por ActorIdentityMismatch não pode avançar watermarks HLC"
        );

        // 3. Envelope válido vinculado ao state.actor ("agent-prod") passa pela fronteira AGI.
        let valid_env = build_scoped_dispatch_envelope(
            "agent-prod",
            "auth-dec-gov-02",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            2,
            2,
        );
        let req_valid = GovernedExecuteRequest {
            policy_id: "pol-prod-v1".into(),
            intent_type: WorkIntentType::Publish,
            target_hex,
            request_key: "req-valid-env".into(),
            claimed_created_at: now,
            action_input_hex: hex::encode(b"payload-3"),
            context_refs_hex: vec![],
            approval: None,
            agi_protocol_envelope: Some(valid_env),
        };
        let (status, body) = post_exec(&req_valid).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            body["decision"],
            json!("HALTED"),
            "envelope válido vinculado ao ator deve passar a fronteira AGI e alcançar o gate seguinte (kill switch): {body}"
        );
        assert_eq!(
            state.agi_protocol_verifier.last_causal_hlc("tenant-prod"),
            Some((now_ms, 2))
        );

        state.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn production_router_enforces_agi_protocol_verifier_and_actor_binding() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let now_ms = u64::try_from(now).unwrap() * 1_000;
        let dir =
            std::env::temp_dir().join(format!("arkhe-gov-agi-verifier-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let policy_signer = SigningKey::from_bytes(&[0x31; 32]);
        let operator_signer = SigningKey::from_bytes(&[0x32; 32]);
        let receipt_signer = SigningKey::from_bytes(&[0x33; 32]);
        let checkpoint_signer = SigningKey::from_bytes(&[0x34; 32]);

        let trust_cfg = GovernedTrustStoreConfig {
            policy_trust: vec![TrustAnchorEntry {
                key_id: "policy-k1".into(),
                public_key_hex: hex::encode(policy_signer.verifying_key().to_bytes()),
            }],
            reviewer_trust: vec![],
            contester_trust: vec![],
            corrector_trust: vec![],
            resolver_trust: vec![],
            operator_trust: vec![TrustAnchorEntry {
                key_id: "op-k1".into(),
                public_key_hex: hex::encode(operator_signer.verifying_key().to_bytes()),
            }],
            revocation_epoch: Some(1),
            min_revocation_epoch: Some(1),
            snapshot_ttl_seconds: Some(300),
            snapshot_fetched_at: Some(now - 5),
        };
        let keys_cfg = GovernedSigningKeysConfig {
            receipt_key_id: "receipt-k1".into(),
            receipt_signing_key_hex: hex::encode(receipt_signer.to_bytes()),
            checkpoint_key_id: "checkpoint-k1".into(),
            checkpoint_signing_key_hex: hex::encode(checkpoint_signer.to_bytes()),
        };

        let trust_path = dir.join("trust.json");
        let keys_path = dir.join("keys.json");
        std::fs::write(&trust_path, serde_json::to_vec(&trust_cfg).unwrap()).unwrap();
        std::fs::write(&keys_path, serde_json::to_vec(&keys_cfg).unwrap()).unwrap();

        let token = "tok-prod-agi-verifier-0123456789";
        let actor = "agent-governed-prod";
        let mount_cfg = GovernedMountConfig {
            activation_db_path: dir.join("activation.sqlite"),
            dispatch_db_path: dir.join("dispatch.sqlite"),
            trust_store_path: trust_path,
            signing_keys_path: keys_path,
            capabilities_path: None,
            token: token.into(),
            actor: actor.into(),
            operator_token: token.into(),
            operator_id: "operator:prod-agi-test".into(),
        };

        let worm = Arc::new(WormGraph::new());
        let (state, app) = build_mounted_router_with_options(
            &mount_cfg,
            Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
            Arc::clone(&worm) as Arc<dyn EvidenceReader>,
            Arc::new(AllowAllTestWarden),
            crate::policy::TrustStoreLoadOptions::production(now),
        )
        .expect("router de produção deve montar com agi_protocol_verifier");

        let post = |uri: &'static str, body: Value| {
            let app = app.clone();
            async move {
                let resp = app
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header("authorization", format!("Bearer {token}"))
                            .header("content-type", "application/json")
                            .body(Body::from(serde_json::to_vec(&body).unwrap()))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = resp.status();
                let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
                let json: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
                (status, json)
            }
        };

        // Ativa política permitindo Publish para garantir que qualquer 403 venha do verificador AGI.
        let doc = ActivePolicyDocument {
            schema: ACTIVE_POLICY_SCHEMA.into(),
            allowed_intents: vec![WorkIntentType::Publish],
            review_required_intents: vec![],
        };
        let cand = doc.to_bytes().unwrap();
        let proposal = Proposal {
            schema: PROPOSAL_SCHEMA.into(),
            proposal_id: "11".repeat(16),
            agent_id: actor.into(),
            previous_candidate_digest: None,
            target_kind: TargetKind::Policy,
            candidate_digest: candidate_digest(&cand),
            context_digest: format!("blake3:{}", "ab".repeat(32)),
            scope: "prod".into(),
        };
        let bundle = sign_policy_bundle(
            PolicyPayload {
                policy_id: "policy-prod-agi".into(),
                statements: serde_json::to_value(&proposal).unwrap(),
            },
            1,
            1,
            "arkhe-founder",
            "policy-k1",
            now - 60,
            now + 3_600,
            &policy_signer,
        );
        let (act_status, act_body) = post(
            "/v1/policies/activate",
            serde_json::to_value(ActivatePolicyRequest {
                bundle,
                candidate_bytes_hex: hex::encode(&cand),
            })
            .unwrap(),
        )
        .await;
        assert_eq!(act_status, StatusCode::OK, "ativação falhou: {act_body}");

        // 1. Efeito protegido (Publish) SEM agi_protocol_envelope deve ser rejeitado fail-closed.
        let (missing_status, missing_body) = post(
            "/v1/governed/execute",
            json!({
                "policy_id": "policy-prod-agi",
                "intent_type": "Publish",
                "target_hex": "aa".repeat(32),
                "action_input_hex": hex::encode(b"protected-no-env"),
                "request_key": "req-prod-no-env",
                "claimed_created_at": now,
                "context_refs_hex": [],
                "approval": null
            }),
        )
        .await;
        assert_eq!(missing_status, StatusCode::FORBIDDEN);
        assert_eq!(missing_body["code"], "UNVERIFIED_IDENTITY_SCOPE");

        // 2. Envelope válido mas com canonical_agent_id divergente do ator autenticado -> 403 ACTOR_IDENTITY_MISMATCH.
        let wrong_actor_env = build_scoped_dispatch_envelope(
            "impostor-agent",
            "auth-dec-mismatch",
            "prod-api",
            "publish",
            "domain.prod",
            now_ms,
            1,
            2,
        );
        let (mismatch_status, mismatch_body) = post(
            "/v1/governed/execute",
            json!({
                "policy_id": "policy-prod-agi",
                "intent_type": "Publish",
                "target_hex": "aa".repeat(32),
                "action_input_hex": hex::encode(b"protected-wrong-actor"),
                "request_key": "req-prod-wrong-actor",
                "claimed_created_at": now,
                "context_refs_hex": [],
                "approval": null,
                "agi_protocol_envelope": wrong_actor_env
            }),
        )
        .await;
        assert_eq!(mismatch_status, StatusCode::FORBIDDEN);
        assert_eq!(mismatch_body["code"], "ACTOR_IDENTITY_MISMATCH");
        assert!(
            mismatch_body["reason"]
                .as_str()
                .unwrap_or("")
                .contains("impostor-agent"),
            "motivo deve citar o agente divergente: {mismatch_body}"
        );

        // 3. Envelope válido com canonical_agent_id == ator autenticado deve atravessar o portão AGI
        //    (alcançando etapas posteriores como kill-switch, sem erro de identidade AGI).
        let valid_env = build_scoped_dispatch_envelope(
            actor,
            "auth-dec-ok",
            "prod-api",
            "publish",
            "domain.prod",
            now_ms,
            2,
            2,
        );
        let (_ok_status, ok_body) = post(
            "/v1/governed/execute",
            json!({
                "policy_id": "policy-prod-agi",
                "intent_type": "Publish",
                "target_hex": "aa".repeat(32),
                "action_input_hex": hex::encode(b"protected-valid-actor"),
                "request_key": "req-prod-valid-actor",
                "claimed_created_at": now,
                "context_refs_hex": [],
                "approval": null,
                "agi_protocol_envelope": valid_env
            }),
        )
        .await;
        assert_ne!(
            ok_body["code"].as_str(),
            Some("UNVERIFIED_IDENTITY_SCOPE"),
            "envelope válido com ator correspondente não pode ser rejeitado por UNVERIFIED_IDENTITY_SCOPE: {ok_body}"
        );
        assert_ne!(
            ok_body["code"].as_str(),
            Some("ACTOR_IDENTITY_MISMATCH"),
            "envelope válido com ator correspondente não pode ser rejeitado por ACTOR_IDENTITY_MISMATCH: {ok_body}"
        );

        state.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "sqlite-dispatch")]
    #[tokio::test]
    async fn build_mounted_router_rejects_duplicate_json_keys_in_trust_and_signing_configs() {
        use super::*;
        use arkhe_warden::{
            CheckGrantRequest, GrantCheckDecision, KillHookOutcome, OutcomeReportRecord,
            RevokedGrantRecord, SignedWardenOrder, WardenClient, WardenError, WardenHaltState,
        };
        use arkhe_wormgraph::WormGraph;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct NoopWarden;

        #[async_trait::async_trait]
        impl WardenClient for NoopWarden {
            async fn check_grant(
                &self,
                request: &CheckGrantRequest,
            ) -> Result<GrantCheckDecision, WardenError> {
                Ok(GrantCheckDecision::Allow {
                    epoch: 1,
                    checked_at_unix: request.now_unix,
                })
            }

            async fn revoke_grant(
                &self,
                _grant_id: &str,
                _principal: &str,
                _reason: &str,
            ) -> Result<RevokedGrantRecord, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn reset_with_signed_order(
                &self,
                _signed_order: &SignedWardenOrder,
            ) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn record_outcome(
                &self,
                _order_id: &str,
                _target_address: &str,
                _outcome: KillHookOutcome,
                _detail: &str,
            ) -> Result<OutcomeReportRecord, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn check_zombie_bound(
                &self,
                _order_id: &str,
                _target_address: &str,
                _age_ms: u64,
            ) -> Result<(), WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn status(&self) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }

            async fn health(&self) -> Result<WardenHaltState, WardenError> {
                Err(WardenError::Protocol("unused".into()))
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let dir =
            std::env::temp_dir().join(format!("arkhe-gov-gw-strict-json-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let policy_pk = hex::encode(
            SigningKey::from_bytes(&[0x41; 32])
                .verifying_key()
                .to_bytes(),
        );
        let op_pk = hex::encode(
            SigningKey::from_bytes(&[0x42; 32])
                .verifying_key()
                .to_bytes(),
        );
        let receipt_sk = hex::encode([0x43u8; 32]);
        let checkpoint_sk = hex::encode([0x44u8; 32]);

        let valid_trust_json = format!(
            r#"{{"policy_trust":[{{"key_id":"policy-k1","public_key_hex":"{policy_pk}"}}],"operator_trust":[{{"key_id":"op-k1","public_key_hex":"{op_pk}"}}],"revocation_epoch":1,"min_revocation_epoch":1,"snapshot_ttl_seconds":300,"snapshot_fetched_at":{}}}"#,
            now - 5
        );
        let dup_trust_json = format!(
            r#"{{"policy_trust":[{{"key_id":"policy-k1","public_key_hex":"{policy_pk}","public_key_hex":"{policy_pk}"}}],"operator_trust":[{{"key_id":"op-k1","public_key_hex":"{op_pk}"}}],"revocation_epoch":1,"min_revocation_epoch":1,"snapshot_ttl_seconds":300,"snapshot_fetched_at":{}}}"#,
            now - 5
        );
        let valid_keys_json = format!(
            r#"{{"receipt_key_id":"receipt-k1","receipt_signing_key_hex":"{receipt_sk}","checkpoint_key_id":"checkpoint-k1","checkpoint_signing_key_hex":"{checkpoint_sk}"}}"#
        );
        let dup_keys_json = format!(
            r#"{{"receipt_key_id":"receipt-k1","receipt_key_id":"receipt-k2","receipt_signing_key_hex":"{receipt_sk}","checkpoint_key_id":"checkpoint-k1","checkpoint_signing_key_hex":"{checkpoint_sk}"}}"#
        );

        let worm = Arc::new(WormGraph::new());

        // 1. Chave duplicada em ARKHE_GOVERNED_TRUST_STORE deve falhar fechado.
        let dup_trust_path = dir.join("dup_trust.json");
        let valid_keys_path = dir.join("valid_keys.json");
        std::fs::write(&dup_trust_path, &dup_trust_json).unwrap();
        std::fs::write(&valid_keys_path, &valid_keys_json).unwrap();
        let mount_dup_trust = GovernedMountConfig {
            activation_db_path: dir.join("act1.sqlite"),
            dispatch_db_path: dir.join("disp1.sqlite"),
            trust_store_path: dup_trust_path,
            signing_keys_path: valid_keys_path.clone(),
            capabilities_path: None,
            token: "tok-strict-1".into(),
            actor: "agent-strict".into(),
            operator_token: "tok-strict-1".into(),
            operator_id: "op-strict".into(),
        };
        let err_trust = build_mounted_router_with_options(
            &mount_dup_trust,
            Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
            Arc::clone(&worm) as Arc<dyn EvidenceReader>,
            Arc::new(NoopWarden),
            crate::policy::TrustStoreLoadOptions::production(now),
        )
        .err()
        .expect("chave JSON duplicada em ARKHE_GOVERNED_TRUST_STORE deve falhar fechado");
        assert!(
            err_trust.contains("ARKHE_GOVERNED_TRUST_STORE"),
            "erro deve citar ARKHE_GOVERNED_TRUST_STORE: {err_trust}"
        );

        // 2. Chave duplicada em ARKHE_GOVERNED_SIGNING_KEYS deve falhar fechado.
        let valid_trust_path = dir.join("valid_trust.json");
        let dup_keys_path = dir.join("dup_keys.json");
        std::fs::write(&valid_trust_path, &valid_trust_json).unwrap();
        std::fs::write(&dup_keys_path, &dup_keys_json).unwrap();
        let mount_dup_keys = GovernedMountConfig {
            activation_db_path: dir.join("act2.sqlite"),
            dispatch_db_path: dir.join("disp2.sqlite"),
            trust_store_path: valid_trust_path,
            signing_keys_path: dup_keys_path,
            capabilities_path: None,
            token: "tok-strict-2".into(),
            actor: "agent-strict".into(),
            operator_token: "tok-strict-2".into(),
            operator_id: "op-strict".into(),
        };
        let err_keys = build_mounted_router_with_options(
            &mount_dup_keys,
            Some(Arc::clone(&worm) as Arc<dyn EvidenceCommitter>),
            Arc::clone(&worm) as Arc<dyn EvidenceReader>,
            Arc::new(NoopWarden),
            crate::policy::TrustStoreLoadOptions::production(now),
        )
        .err()
        .expect("chave JSON duplicada em ARKHE_GOVERNED_SIGNING_KEYS deve falhar fechado");
        assert!(
            err_keys.contains("ARKHE_GOVERNED_SIGNING_KEYS"),
            "erro deve citar ARKHE_GOVERNED_SIGNING_KEYS: {err_keys}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
