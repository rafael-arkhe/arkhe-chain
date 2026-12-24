//! End-to-end governed execution cycle (I1–I7):
//! `SignedPolicyBundle` -> `SqliteActivationStore` -> `ContainmentGate`
//! -> observable effect -> signed `ExecutionReceipt` -> `rbb::mmr` inclusion
//! -> offline verification against a signed `MmrCheckpoint`.
//!
//! Receipts and checkpoints use Ed25519 (`verify_strict`), matching Camada 0
//! (`arkhe-governance::policy_bundle`). Receipts prove occurrence, policy
//! binding, and integrity — not semantic correctness of the output.

use crate::activation_sqlite::{OutboxError, OutboxRecord, SqliteActivationStore};
use crate::{AuthorizationDecision, ContainmentGate};
use arkhe_core::work::WorkIntent;
use arkhe_core::{canonical, CanonicalEncode, Digest32};
use arkhe_governance::activation::candidate_digest;
use arkhe_governance::policy_bundle::{SignaturePolicy, TrustStore};
use arkhe_governance::PolicyResolver;
use arkhe_verify_core::rbb::mmr::{self, Frontier, Proof};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

pub use crate::active_policy::{ActivePolicyDocument, ActivePolicyResolver, ACTIVE_POLICY_SCHEMA};
pub use crate::governed_checkpoint_store::{
    compute_checkpoint_digest, compute_checkpoint_handle_token, compute_layer_states_digest,
    CheckpointError, CheckpointHandle, CheckpointKillSwitchStatus, PreparedRollback,
    RollbackVerificationReceipt, SqliteCheckpointStore,
};
use crate::governed_offline_verify::{decode_hash32, decode_sig64};
pub use crate::governed_offline_verify::{
    parse_blake3_digest, verify_offline_bundle, verify_offline_contestation_block_bundle,
    verify_offline_contestation_bundle, verify_offline_correction_bundle,
    verify_offline_resolution_bundle, OfflineVerifyError,
};
pub const EXECUTION_RECEIPT_SCHEMA: &str = "arkhe.kernel.execution-receipt/1";
pub const MMR_CHECKPOINT_SCHEMA: &str = "arkhe.kernel.mmr-checkpoint/1";
pub const REVIEW_APPROVAL_SCHEMA: &str = "arkhe.kernel.review-approval/1";
pub const CONTESTATION_RECORD_SCHEMA: &str = "arkhe.kernel.contestation-record/1";
pub const CORRECTION_RECORD_SCHEMA: &str = "arkhe.kernel.correction-record/1";
pub const RESOLUTION_RECORD_SCHEMA: &str = "arkhe.kernel.resolution-record/1";

const DOMAIN_ACTION_INPUT: &[u8] = b"AKG:ACTION:INPUT:v1\0";
const DOMAIN_ACTION_OUTPUT: &[u8] = b"AKG:ACTION:OUTPUT:v1\0";
const DOMAIN_GOVERNED_ACTION: &[u8] = b"AKG:GOVERNED:ACTION:v1\0";
const DOMAIN_RECEIPT_LEAF: &[u8] = b"AKG:EXECUTION:RECEIPT:LEAF:v1\0";
const DOMAIN_CONTESTATION_LEAF: &[u8] = b"AKG:CONTESTATION:RECORD:LEAF:v1\0";
const DOMAIN_CORRECTION_LEAF: &[u8] = b"AKG:CORRECTION:RECORD:LEAF:v1\0";
const DOMAIN_RESOLUTION_LEAF: &[u8] = b"AKG:RESOLUTION:RECORD:LEAF:v1\0";

/// Compute the canonical `blake3:<64hex>` action digest binding both a
/// `WorkIntent` digest and the exact action input digest.
pub fn compute_action_digest(intent_digest: &str, action_input_digest: &str) -> String {
    let encoded = canonical::encode_value(&json!({
        "intent_digest": intent_digest,
        "action_input_digest": action_input_digest,
    }));
    format!(
        "blake3:{}",
        Digest32::blake3(DOMAIN_GOVERNED_ACTION, &encoded).to_hex()
    )
}

/// Signed single-use approval binding an exact action digest to the exact
/// active policy digest and committed activation event digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewApproval {
    pub schema: String,
    /// 32 lowercase hex characters: single-use nonce consumed atomically in SQLite WAL.
    pub approval_id: String,
    pub action_digest: String,
    pub policy_digest: String,
    pub activation_event_digest: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub reviewer_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for ReviewApproval {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:REVIEW:APPROVAL:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "approval_id": self.approval_id,
            "action_digest": self.action_digest,
            "policy_digest": self.policy_digest,
            "activation_event_digest": self.activation_event_digest,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "reviewer_key_id": self.reviewer_key_id,
        })
    }
}

impl ReviewApproval {
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(&self, trust: &TrustStore, now: i64) -> Result<(), String> {
        if self.schema != REVIEW_APPROVAL_SCHEMA {
            return Err(format!("unknown review approval schema {:?}", self.schema));
        }
        if self.approval_id.len() != 32
            || !self
                .approval_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("approval_id must be 32 lowercase hex characters".into());
        }
        if self.issued_at > self.expires_at {
            return Err("malformed approval validity window".into());
        }
        if now < self.issued_at {
            return Err("review approval not yet valid".into());
        }
        if now >= self.expires_at {
            return Err("review approval expired".into());
        }
        if trust.is_empty() {
            return Err("reviewer trust store is empty".into());
        }
        let sig_bytes =
            decode_sig64(&self.signature_hex).ok_or("malformed review approval signature")?;
        let key = trust
            .get(&self.reviewer_key_id)
            .ok_or_else(|| format!("unknown reviewer key {}", self.reviewer_key_id))?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| "invalid review approval signature".to_string())
    }
}

/// Outcome bound into a signed [`ExecutionReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReceiptOutcome {
    Executed {
        authorization_ref: String,
        observed_output_digest: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
    },
    ReviewRequired {
        action_digest: String,
        policy_digest: String,
        activation_event_digest: String,
        reason: String,
    },
    ContestedBlocked {
        contested_receipt_digest: String,
        contestation_digest: String,
        reason: String,
    },
    Rejected {
        reason: String,
    },
}

/// Signed receipt binding an action attempt (executed or refused) to the active
/// policy, its activation event, and the observed input/output digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceipt {
    pub schema: String,
    pub policy_id: String,
    pub policy_version: Option<u64>,
    pub policy_bundle_digest: Option<String>,
    pub active_candidate_digest: Option<String>,
    pub activation_event_digest: Option<String>,
    pub intent_digest: String,
    pub action_input_digest: String,
    pub outcome: ReceiptOutcome,
    pub executed_at: i64,
    pub signer_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for ExecutionReceipt {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:EXECUTION:RECEIPT:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_bundle_digest": self.policy_bundle_digest,
            "active_candidate_digest": self.active_candidate_digest,
            "activation_event_digest": self.activation_event_digest,
            "intent_digest": self.intent_digest,
            "action_input_digest": self.action_input_digest,
            "outcome": self.outcome,
            "executed_at": self.executed_at,
            "signer_key_id": self.signer_key_id,
        })
    }
}

impl ExecutionReceipt {
    /// Sign the canonical unsigned projection of the receipt with Ed25519.
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    /// Verify schema and Ed25519 signature (`verify_strict`) against `trust`.
    pub fn verify(&self, trust: &TrustStore) -> Result<(), OfflineVerifyError> {
        if self.schema != EXECUTION_RECEIPT_SCHEMA {
            return Err(OfflineVerifyError::InvalidReceiptSchema(
                self.schema.clone(),
            ));
        }
        let sig_bytes =
            decode_sig64(&self.signature_hex).ok_or(OfflineVerifyError::InvalidReceiptSignature)?;
        let key = trust
            .get(&self.signer_key_id)
            .ok_or_else(|| OfflineVerifyError::UnknownReceiptKey(self.signer_key_id.clone()))?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| OfflineVerifyError::InvalidReceiptSignature)
    }

    /// Canonical serialized bytes covering both the unsigned receipt payload and
    /// its signature. Used for byte-exact preservation checks and MMR leaf hashing.
    pub fn canonical_signed_bytes(&self) -> Vec<u8> {
        canonical::encode_value(&json!({
            "unsigned": self.unsigned_projection(),
            "signature_hex": self.signature_hex,
        }))
    }

    /// Canonical 32-byte MMR leaf digest covering both the unsigned receipt
    /// payload and its signature so any tampering breaks MMR inclusion.
    pub fn leaf_hash(&self) -> [u8; 32] {
        Digest32::blake3(DOMAIN_RECEIPT_LEAF, &self.canonical_signed_bytes()).0
    }

    /// Formatted `blake3:<64hex>` MMR leaf digest of this receipt.
    pub fn leaf_digest_str(&self) -> String {
        format!("blake3:{}", hex::encode(self.leaf_hash()))
    }
}

/// Signed append-only contestation record disputing an existing receipt without
/// mutating, removing, or reordering the original receipt in the MMR.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContestationRecord {
    pub schema: String,
    /// 32 lowercase hex characters identifying this contestation record.
    pub contestation_id: String,
    /// `blake3:<64hex>` MMR leaf digest of the disputed receipt.
    pub receipt_digest: String,
    /// `blake3:<64hex>` active policy candidate digest bound to the disputed receipt.
    pub policy_digest: String,
    /// `blake3:<64hex>` activation event digest bound to the disputed receipt.
    pub activation_event_digest: String,
    pub reason: String,
    pub contested_at: i64,
    pub contester_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for ContestationRecord {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:CONTESTATION:RECORD:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "contestation_id": self.contestation_id,
            "receipt_digest": self.receipt_digest,
            "policy_digest": self.policy_digest,
            "activation_event_digest": self.activation_event_digest,
            "reason": self.reason,
            "contested_at": self.contested_at,
            "contester_key_id": self.contester_key_id,
        })
    }
}

impl ContestationRecord {
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(&self, trust: &TrustStore) -> Result<(), OfflineVerifyError> {
        if self.schema != CONTESTATION_RECORD_SCHEMA {
            return Err(OfflineVerifyError::InvalidContestationSchema(
                self.schema.clone(),
            ));
        }
        if self.contestation_id.len() != 32
            || !self
                .contestation_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(OfflineVerifyError::InvalidContestationSignature);
        }
        if self.reason.trim().is_empty() {
            return Err(OfflineVerifyError::InvalidContestationSignature);
        }
        let sig_bytes = decode_sig64(&self.signature_hex)
            .ok_or(OfflineVerifyError::InvalidContestationSignature)?;
        let key = trust.get(&self.contester_key_id).ok_or_else(|| {
            OfflineVerifyError::UnknownContesterKey(self.contester_key_id.clone())
        })?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| OfflineVerifyError::InvalidContestationSignature)
    }

    pub fn canonical_signed_bytes(&self) -> Vec<u8> {
        canonical::encode_value(&json!({
            "unsigned": self.unsigned_projection(),
            "signature_hex": self.signature_hex,
        }))
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        Digest32::blake3(DOMAIN_CONTESTATION_LEAF, &self.canonical_signed_bytes()).0
    }

    pub fn leaf_digest_str(&self) -> String {
        format!("blake3:{}", hex::encode(self.leaf_hash()))
    }
}

/// Admission errors returned when a [`ContestationRecord`] fails signature or
/// triple-binding checks against existing MMR evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContestationError {
    InvalidRecord(String),
    ReceiptNotFound,
    PolicyDigestMismatch {
        expected: Option<String>,
        found: String,
    },
    ActivationEventDigestMismatch {
        expected: Option<String>,
        found: String,
    },
    Storage(String),
}

/// Signed append-only superseding correction proposal referencing an active
/// [`ContestationRecord`] and the disputed [`ExecutionReceipt`] without
/// mutating prior evidence or lifting the active contestation block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorrectionRecord {
    pub schema: String,
    /// 32 lowercase hex characters identifying this correction record.
    pub correction_id: String,
    /// `blake3:<64hex>` MMR leaf digest of the active contestation being addressed.
    pub contestation_digest: String,
    /// `blake3:<64hex>` MMR leaf digest of the original receipt being superseded.
    pub superseded_receipt_digest: String,
    /// `blake3:<64hex>` active policy candidate digest bound to the original execution.
    pub policy_digest: String,
    /// `blake3:<64hex>` digest of the proposed corrected output/content.
    pub corrected_output_digest: String,
    pub justification: String,
    pub corrected_at: i64,
    pub corrector_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for CorrectionRecord {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:CORRECTION:RECORD:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "correction_id": self.correction_id,
            "contestation_digest": self.contestation_digest,
            "superseded_receipt_digest": self.superseded_receipt_digest,
            "policy_digest": self.policy_digest,
            "corrected_output_digest": self.corrected_output_digest,
            "justification": self.justification,
            "corrected_at": self.corrected_at,
            "corrector_key_id": self.corrector_key_id,
        })
    }
}

impl CorrectionRecord {
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(&self, trust: &TrustStore) -> Result<(), OfflineVerifyError> {
        if self.schema != CORRECTION_RECORD_SCHEMA {
            return Err(OfflineVerifyError::InvalidCorrectionSchema(
                self.schema.clone(),
            ));
        }
        if self.correction_id.len() != 32
            || !self
                .correction_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(OfflineVerifyError::InvalidCorrectionSignature);
        }
        if parse_blake3_digest(&self.corrected_output_digest).is_none() {
            return Err(OfflineVerifyError::InvalidCorrectionSignature);
        }
        if self.justification.trim().is_empty() {
            return Err(OfflineVerifyError::InvalidCorrectionSignature);
        }
        let sig_bytes = decode_sig64(&self.signature_hex)
            .ok_or(OfflineVerifyError::InvalidCorrectionSignature)?;
        let key = trust.get(&self.corrector_key_id).ok_or_else(|| {
            OfflineVerifyError::UnknownCorrectorKey(self.corrector_key_id.clone())
        })?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| OfflineVerifyError::InvalidCorrectionSignature)
    }

    pub fn canonical_signed_bytes(&self) -> Vec<u8> {
        canonical::encode_value(&json!({
            "unsigned": self.unsigned_projection(),
            "signature_hex": self.signature_hex,
        }))
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        Digest32::blake3(DOMAIN_CORRECTION_LEAF, &self.canonical_signed_bytes()).0
    }

    pub fn leaf_digest_str(&self) -> String {
        format!("blake3:{}", hex::encode(self.leaf_hash()))
    }
}

/// Admission errors returned when a [`CorrectionRecord`] lacks a verifiable
/// active contestation basis or fails binding/signature checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorrectionError {
    InvalidRecord(String),
    ContestationNotFound,
    ContestationNotActive,
    ReceiptDigestMismatch { expected: String, found: String },
    PolicyDigestMismatch { expected: String, found: String },
    Storage(String),
}

/// Governance decision recorded by a [`ResolutionRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolutionOutcome {
    /// Dispute closed by accepting a verified superseding [`CorrectionRecord`].
    ResolvedWithSupersession,
    /// Dispute dismissed after audit; closes this specific contestation.
    ContestationDismissed,
    /// Dispute upheld; keeps this contestation active until a subsequent
    /// authorized transition (e.g., superseding correction + resolution).
    ContestationUpheld,
}

/// Signed append-only governance resolution record closing (or upholding) one
/// specific [`ContestationRecord`] without mutating prior evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionRecord {
    pub schema: String,
    /// 32 lowercase hex characters identifying this resolution decision.
    pub resolution_id: String,
    /// `blake3:<64hex>` MMR leaf digest of the contestation being decided.
    pub contestation_digest: String,
    /// `blake3:<64hex>` MMR leaf digest of the disputed original receipt.
    pub receipt_digest: String,
    /// `blake3:<64hex>` active policy candidate digest bound to the dispute.
    pub policy_digest: String,
    /// Required for `ResolvedWithSupersession`; optional otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction_digest: Option<String>,
    pub outcome: ResolutionOutcome,
    pub rationale: String,
    pub resolved_at: i64,
    pub resolver_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for ResolutionRecord {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:RESOLUTION:RECORD:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "resolution_id": self.resolution_id,
            "contestation_digest": self.contestation_digest,
            "receipt_digest": self.receipt_digest,
            "policy_digest": self.policy_digest,
            "correction_digest": self.correction_digest,
            "outcome": self.outcome,
            "rationale": self.rationale,
            "resolved_at": self.resolved_at,
            "resolver_key_id": self.resolver_key_id,
        })
    }
}

impl ResolutionRecord {
    pub fn sign(&mut self, signer: &SigningKey) {
        let sig = signer.sign(&self.canonical_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(&self, trust: &TrustStore) -> Result<(), OfflineVerifyError> {
        if self.schema != RESOLUTION_RECORD_SCHEMA {
            return Err(OfflineVerifyError::InvalidResolutionSchema(
                self.schema.clone(),
            ));
        }
        if self.resolution_id.len() != 32
            || !self
                .resolution_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(OfflineVerifyError::InvalidResolutionSignature);
        }
        if self.rationale.trim().is_empty() {
            return Err(OfflineVerifyError::InvalidResolutionSignature);
        }
        let sig_bytes = decode_sig64(&self.signature_hex)
            .ok_or(OfflineVerifyError::InvalidResolutionSignature)?;
        let key = trust
            .get(&self.resolver_key_id)
            .ok_or_else(|| OfflineVerifyError::UnknownResolverKey(self.resolver_key_id.clone()))?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| OfflineVerifyError::InvalidResolutionSignature)
    }

    pub fn canonical_signed_bytes(&self) -> Vec<u8> {
        canonical::encode_value(&json!({
            "unsigned": self.unsigned_projection(),
            "signature_hex": self.signature_hex,
        }))
    }

    pub fn leaf_hash(&self) -> [u8; 32] {
        Digest32::blake3(DOMAIN_RESOLUTION_LEAF, &self.canonical_signed_bytes()).0
    }

    pub fn leaf_digest_str(&self) -> String {
        format!("blake3:{}", hex::encode(self.leaf_hash()))
    }
}

/// Admission errors returned when a [`ResolutionRecord`] fails authority
/// separation, binding, replay, or state checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionError {
    InvalidRecord(String),
    ConflictingAuthority(String),
    ContestationNotFound,
    ContestationAlreadyResolved,
    ResolutionAlreadyRecorded,
    ContestationNotActive,
    ReceiptDigestMismatch { expected: String, found: String },
    PolicyDigestMismatch { expected: String, found: String },
    CorrectionRequired,
    CorrectionNotFound,
    CorrectionBindingMismatch(String),
    Storage(String),
}

/// Signed MMR root checkpoint used by an independent offline verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MmrCheckpoint {
    pub schema: String,
    pub leaf_count: u64,
    pub root_hex: String,
    pub issued_at: i64,
    pub signer_key_id: String,
    pub signature_hex: String,
}

impl CanonicalEncode for MmrCheckpoint {
    const DOMAIN_OBJECT: &'static [u8] = b"AKG:MMR:CHECKPOINT:v1\0";

    fn unsigned_projection(&self) -> Value {
        json!({
            "schema": self.schema,
            "leaf_count": self.leaf_count,
            "root_hex": self.root_hex,
            "issued_at": self.issued_at,
            "signer_key_id": self.signer_key_id,
        })
    }
}

impl MmrCheckpoint {
    pub fn sign(
        leaf_count: u64,
        root: [u8; 32],
        issued_at: i64,
        signer_key_id: impl Into<String>,
        signer: &SigningKey,
    ) -> Self {
        let mut cp = Self {
            schema: MMR_CHECKPOINT_SCHEMA.into(),
            leaf_count,
            root_hex: hex::encode(root),
            issued_at,
            signer_key_id: signer_key_id.into(),
            signature_hex: String::new(),
        };
        let sig = signer.sign(&cp.canonical_bytes());
        cp.signature_hex = hex::encode(sig.to_bytes());
        cp
    }

    pub fn verify(&self, trust: &TrustStore) -> Result<[u8; 32], OfflineVerifyError> {
        if self.schema != MMR_CHECKPOINT_SCHEMA {
            return Err(OfflineVerifyError::InvalidCheckpointSchema(
                self.schema.clone(),
            ));
        }
        let root =
            decode_hash32(&self.root_hex).ok_or(OfflineVerifyError::InvalidCheckpointSignature)?;
        let sig_bytes = decode_sig64(&self.signature_hex)
            .ok_or(OfflineVerifyError::InvalidCheckpointSignature)?;
        let key = trust
            .get(&self.signer_key_id)
            .ok_or_else(|| OfflineVerifyError::UnknownCheckpointKey(self.signer_key_id.clone()))?;
        key.verify_strict(&self.canonical_bytes(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| OfflineVerifyError::InvalidCheckpointSignature)?;
        Ok(root)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmrLeafKind {
    ActivationEvent,
    ExecutionReceiptExecuted,
    ExecutionReceiptReviewRequired,
    ExecutionReceiptContestedBlocked,
    ExecutionReceiptRejected,
    ContestationRecord,
    CorrectionRecord,
    ResolutionRecord,
    /// Envelope canônico de evidência fotônica ou escalonamento Ring 6 (V1/H5).
    PhotonicEvidence,
    /// Evento de escalonamento de tripwire `pre-FEC BER` (`PHOT-I12`) para `L2`/`L3`/`Ring6`.
    PhotonicTripwireEscalation,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MmrEntry {
    pub leaf_index: u64,
    pub dedup_key: String,
    pub kind: MmrLeafKind,
    pub record: [u8; 32],
}

#[derive(Debug, Clone)]
struct StoredReceipt {
    leaf_index: u64,
    receipt: ExecutionReceipt,
    canonical_bytes: Vec<u8>,
    target: Option<Digest32>,
}

#[derive(Debug, Clone)]
struct StoredContestation {
    leaf_index: u64,
    record: ContestationRecord,
    canonical_bytes: Vec<u8>,
    target: Option<Digest32>,
}

#[derive(Debug, Clone)]
struct StoredCorrection {
    leaf_index: u64,
    record: CorrectionRecord,
    canonical_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct StoredResolution {
    leaf_index: u64,
    canonical_bytes: Vec<u8>,
}

type ActiveTargetContestation = ([u8; 32], [u8; 32]);

/// Append-only MMR log backed by [`arkhe_verify_core::rbb::mmr::Frontier`] with
/// idempotent projection of activation outbox records, execution receipts,
/// append-only contestation records, superseding correction records, and
/// governance resolution records.
#[derive(Debug, Default)]
pub struct MmrLog {
    frontier: Frontier,
    entries: Vec<MmrEntry>,
    receipts: HashMap<[u8; 32], StoredReceipt>,
    contestations: HashMap<[u8; 32], StoredContestation>,
    corrections: HashMap<[u8; 32], StoredCorrection>,
    resolutions: HashMap<[u8; 32], StoredResolution>,
    /// Active contestations per receipt (`receipt_leaf -> Vec<contestation_leaf>`).
    active_contestations_by_receipt: HashMap<[u8; 32], Vec<[u8; 32]>>,
    /// Trusted server-side target scope index (`target -> Vec<(receipt_leaf, contestation_leaf)>`),
    /// supporting multiple simultaneous contestations per target without conflating them.
    active_contestations_by_target: HashMap<Digest32, Vec<ActiveTargetContestation>>,
    /// Contestations terminally closed by `ResolvedWithSupersession` or `ContestationDismissed`.
    resolved_contestations: HashSet<[u8; 32]>,
    /// Resolution IDs already recorded (prevents replaying even `ContestationUpheld`).
    recorded_resolution_ids: HashSet<String>,
    /// Envelopes de evidência ancorados diretamente no MMR V1/H5 (`record_hash -> (leaf_index, envelope)`).
    evidence_envelopes: HashMap<Digest32, (u64, arkhe_core::evidence::EvidenceEnvelope)>,
}

impl MmrLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a record idempotently by `dedup_key`. Re-projecting the same
    /// key with the same 32-byte digest returns the existing leaf index; a
    /// divergent digest fails with [`OutboxError::IntegrityViolation`].
    pub fn append_idempotent(
        &mut self,
        dedup_key: impl Into<String>,
        kind: MmrLeafKind,
        record: [u8; 32],
        seq_for_err: u64,
    ) -> Result<u64, OutboxError> {
        let dedup_key = dedup_key.into();
        if let Some(existing) = self.entries.iter().find(|e| e.dedup_key == dedup_key) {
            if existing.record != record {
                return Err(OutboxError::IntegrityViolation {
                    seq: seq_for_err,
                    reason: format!("divergent digest for MMR key {dedup_key}"),
                });
            }
            return Ok(existing.leaf_index);
        }

        let leaf_index = self
            .frontier
            .append(&record)
            .map_err(|e| OutboxError::Storage(format!("mmr append failed: {e}")))?;
        self.entries.push(MmrEntry {
            leaf_index,
            dedup_key,
            kind,
            record,
        });
        Ok(leaf_index)
    }

    /// Append a signed [`ExecutionReceipt`] and retain its exact canonical bytes
    /// and leaf index for immutable audit and contestation binding verification.
    pub fn append_receipt(
        &mut self,
        receipt: &ExecutionReceipt,
        kind: MmrLeafKind,
    ) -> Result<u64, OutboxError> {
        self.append_receipt_with_target(receipt, kind, None)
    }

    /// Append a signed [`ExecutionReceipt`] associated with a trusted `WorkIntent::target`
    /// so target-scoped active contestations cannot be bypassed by omitting client references.
    pub fn append_receipt_with_target(
        &mut self,
        receipt: &ExecutionReceipt,
        kind: MmrLeafKind,
        target: Option<Digest32>,
    ) -> Result<u64, OutboxError> {
        let leaf = receipt.leaf_hash();
        let canonical_bytes = receipt.canonical_signed_bytes();
        let leaf_index =
            self.append_idempotent(format!("receipt:{}", hex::encode(leaf)), kind, leaf, 0)?;
        self.receipts.entry(leaf).or_insert_with(|| StoredReceipt {
            leaf_index,
            receipt: receipt.clone(),
            canonical_bytes,
            target,
        });
        Ok(leaf_index)
    }

    /// Admit a signed [`ContestationRecord`] and append it as a new typed MMR leaf
    /// without modifying, removing, or reordering the disputed receipt.
    ///
    /// Enforces C1.1 before appending: signature validity plus exact match of
    /// `(receipt_digest, policy_digest, activation_event_digest)` against the
    /// stored original receipt. Marks the contestation active for both explicit
    /// receipt dependency (`context_refs`) and trusted target-scope tracking.
    pub fn admit_contestation(
        &mut self,
        record: &ContestationRecord,
        contester_trust: &TrustStore,
    ) -> Result<u64, ContestationError> {
        record
            .verify(contester_trust)
            .map_err(|e| ContestationError::InvalidRecord(format!("{e:?}")))?;

        let receipt_leaf = parse_blake3_digest(&record.receipt_digest)
            .ok_or(ContestationError::ReceiptNotFound)?;
        let (stored_policy, stored_activation, stored_target) = {
            let stored = self
                .receipts
                .get(&receipt_leaf)
                .ok_or(ContestationError::ReceiptNotFound)?;
            (
                stored.receipt.active_candidate_digest.clone(),
                stored.receipt.activation_event_digest.clone(),
                stored.target,
            )
        };

        if stored_policy.as_deref() != Some(record.policy_digest.as_str()) {
            return Err(ContestationError::PolicyDigestMismatch {
                expected: stored_policy,
                found: record.policy_digest.clone(),
            });
        }

        if stored_activation.as_deref() != Some(record.activation_event_digest.as_str()) {
            return Err(ContestationError::ActivationEventDigestMismatch {
                expected: stored_activation,
                found: record.activation_event_digest.clone(),
            });
        }

        let contestation_leaf = record.leaf_hash();
        let canonical_bytes = record.canonical_signed_bytes();
        let leaf_index = self
            .append_idempotent(
                format!("contestation:{}", record.contestation_id),
                MmrLeafKind::ContestationRecord,
                contestation_leaf,
                0,
            )
            .map_err(|e| ContestationError::Storage(format!("{e:?}")))?;

        self.contestations
            .entry(contestation_leaf)
            .or_insert_with(|| StoredContestation {
                leaf_index,
                record: record.clone(),
                canonical_bytes,
                target: stored_target,
            });
        let receipt_entry = self
            .active_contestations_by_receipt
            .entry(receipt_leaf)
            .or_default();
        if !receipt_entry.contains(&contestation_leaf) {
            receipt_entry.push(contestation_leaf);
        }
        if let Some(target) = stored_target {
            let target_entry = self
                .active_contestations_by_target
                .entry(target)
                .or_default();
            let pair = (receipt_leaf, contestation_leaf);
            if !target_entry.contains(&pair) {
                target_entry.push(pair);
            }
        }

        Ok(leaf_index)
    }

    /// Admit a signed superseding [`CorrectionRecord`] and append it as a single
    /// new typed leaf (`MmrLeafKind::CorrectionRecord`) without mutating prior
    /// records or lifting the active contestation block (C3.1–C3.3).
    pub fn admit_correction(
        &mut self,
        record: &CorrectionRecord,
        corrector_trust: &TrustStore,
    ) -> Result<u64, CorrectionError> {
        record
            .verify(corrector_trust)
            .map_err(|e| CorrectionError::InvalidRecord(format!("{e:?}")))?;

        let contestation_leaf = parse_blake3_digest(&record.contestation_digest)
            .ok_or(CorrectionError::ContestationNotFound)?;
        let stored_cont = self
            .contestations
            .get(&contestation_leaf)
            .ok_or(CorrectionError::ContestationNotFound)?;

        let expected_receipt_digest = stored_cont.record.receipt_digest.clone();
        let expected_policy_digest = stored_cont.record.policy_digest.clone();

        if record.superseded_receipt_digest != expected_receipt_digest {
            return Err(CorrectionError::ReceiptDigestMismatch {
                expected: expected_receipt_digest,
                found: record.superseded_receipt_digest.clone(),
            });
        }

        if record.policy_digest != expected_policy_digest {
            return Err(CorrectionError::PolicyDigestMismatch {
                expected: expected_policy_digest,
                found: record.policy_digest.clone(),
            });
        }

        let receipt_leaf = parse_blake3_digest(&expected_receipt_digest)
            .ok_or(CorrectionError::ContestationNotActive)?;
        let is_active = self
            .active_contestations_by_receipt
            .get(&receipt_leaf)
            .is_some_and(|list| list.contains(&contestation_leaf));
        if !is_active {
            return Err(CorrectionError::ContestationNotActive);
        }

        let correction_leaf = record.leaf_hash();
        let canonical_bytes = record.canonical_signed_bytes();
        let leaf_index = self
            .append_idempotent(
                format!("correction:{}", record.correction_id),
                MmrLeafKind::CorrectionRecord,
                correction_leaf,
                0,
            )
            .map_err(|e| CorrectionError::Storage(format!("{e:?}")))?;

        self.corrections
            .entry(correction_leaf)
            .or_insert_with(|| StoredCorrection {
                leaf_index,
                record: record.clone(),
                canonical_bytes,
            });

        // C3.3: Deliberately keep active_contestations_by_receipt and
        // active_contestations_by_target intact until an explicit ResolutionRecord.
        Ok(leaf_index)
    }

    /// Admit a signed [`ResolutionRecord`] under a single consistency boundary
    /// (C5.1–C5.4): verifies resolver authority AND effective key separation
    /// from contester and corrector, validates active contestation and optional
    /// superseding correction bindings, rejects replay (including `ContestationUpheld`),
    /// appends exactly one `MmrLeafKind::ResolutionRecord` leaf, and updates
    /// only this specific contestation's active state atomically.
    pub fn admit_resolution(
        &mut self,
        record: &ResolutionRecord,
        resolver_trust: &TrustStore,
        contester_trust: &TrustStore,
        corrector_trust: &TrustStore,
    ) -> Result<u64, ResolutionError> {
        record
            .verify(resolver_trust)
            .map_err(|e| ResolutionError::InvalidRecord(format!("{e:?}")))?;

        if self.recorded_resolution_ids.contains(&record.resolution_id) {
            return Err(ResolutionError::ResolutionAlreadyRecorded);
        }

        let contestation_leaf = parse_blake3_digest(&record.contestation_digest)
            .ok_or(ResolutionError::ContestationNotFound)?;
        let stored_cont = self
            .contestations
            .get(&contestation_leaf)
            .ok_or(ResolutionError::ContestationNotFound)?
            .clone();

        if self.resolved_contestations.contains(&contestation_leaf) {
            return Err(ResolutionError::ContestationAlreadyResolved);
        }

        let expected_receipt_digest = stored_cont.record.receipt_digest.clone();
        let expected_policy_digest = stored_cont.record.policy_digest.clone();

        if record.receipt_digest != expected_receipt_digest {
            return Err(ResolutionError::ReceiptDigestMismatch {
                expected: expected_receipt_digest,
                found: record.receipt_digest.clone(),
            });
        }
        if record.policy_digest != expected_policy_digest {
            return Err(ResolutionError::PolicyDigestMismatch {
                expected: expected_policy_digest,
                found: record.policy_digest.clone(),
            });
        }

        let receipt_leaf = parse_blake3_digest(&expected_receipt_digest)
            .ok_or(ResolutionError::ContestationNotActive)?;
        let is_active = self
            .active_contestations_by_receipt
            .get(&receipt_leaf)
            .is_some_and(|list| list.contains(&contestation_leaf));
        if !is_active {
            return Err(ResolutionError::ContestationNotActive);
        }

        // Enforce effective authority separation from the contester — checking BOTH
        // key_id AND the actual Ed25519 verifying key bytes (blocks misconfiguration
        // where the same public key was inserted into multiple trust stores).
        let resolver_pub = resolver_trust
            .get(&record.resolver_key_id)
            .ok_or_else(|| ResolutionError::InvalidRecord("resolver key missing".into()))?
            .to_bytes();
        if record.resolver_key_id == stored_cont.record.contester_key_id {
            return Err(ResolutionError::ConflictingAuthority(
                "resolver_key_id cannot equal contester_key_id".into(),
            ));
        }
        if let Some(contester_key) = contester_trust.get(&stored_cont.record.contester_key_id) {
            if contester_key.to_bytes() == resolver_pub {
                return Err(ResolutionError::ConflictingAuthority(
                    "resolver public key cannot match contester public key".into(),
                ));
            }
        }

        // Validate superseding correction binding (required for ResolvedWithSupersession)
        // and enforce authority separation from the corrector whenever a correction is linked.
        match (record.outcome, &record.correction_digest) {
            (ResolutionOutcome::ResolvedWithSupersession, None) => {
                return Err(ResolutionError::CorrectionRequired);
            }
            (_, Some(corr_digest)) => {
                let corr_leaf =
                    parse_blake3_digest(corr_digest).ok_or(ResolutionError::CorrectionNotFound)?;
                let stored_corr = self
                    .corrections
                    .get(&corr_leaf)
                    .ok_or(ResolutionError::CorrectionNotFound)?;

                if stored_corr.record.contestation_digest != record.contestation_digest {
                    return Err(ResolutionError::CorrectionBindingMismatch(
                        "correction contestation_digest mismatch".into(),
                    ));
                }
                if stored_corr.record.superseded_receipt_digest != record.receipt_digest {
                    return Err(ResolutionError::CorrectionBindingMismatch(
                        "correction superseded_receipt_digest mismatch".into(),
                    ));
                }
                if stored_corr.record.policy_digest != record.policy_digest {
                    return Err(ResolutionError::CorrectionBindingMismatch(
                        "correction policy_digest mismatch".into(),
                    ));
                }

                if record.resolver_key_id == stored_corr.record.corrector_key_id {
                    return Err(ResolutionError::ConflictingAuthority(
                        "resolver_key_id cannot equal corrector_key_id".into(),
                    ));
                }
                if let Some(corrector_key) =
                    corrector_trust.get(&stored_corr.record.corrector_key_id)
                {
                    if corrector_key.to_bytes() == resolver_pub {
                        return Err(ResolutionError::ConflictingAuthority(
                            "resolver public key cannot match corrector public key".into(),
                        ));
                    }
                }
            }
            (_, None) => {}
        }

        // Single consistency boundary: append ResolutionRecord leaf and update active
        // contestation indices strictly for THIS contestation_leaf.
        let resolution_leaf = record.leaf_hash();
        let canonical_bytes = record.canonical_signed_bytes();
        let leaf_index = self
            .append_idempotent(
                format!("resolution:{}", record.resolution_id),
                MmrLeafKind::ResolutionRecord,
                resolution_leaf,
                0,
            )
            .map_err(|e| ResolutionError::Storage(format!("{e:?}")))?;

        self.resolutions
            .entry(resolution_leaf)
            .or_insert_with(|| StoredResolution {
                leaf_index,
                canonical_bytes,
            });
        self.recorded_resolution_ids
            .insert(record.resolution_id.clone());

        match record.outcome {
            ResolutionOutcome::ResolvedWithSupersession
            | ResolutionOutcome::ContestationDismissed => {
                self.resolved_contestations.insert(contestation_leaf);
                if let Some(list) = self.active_contestations_by_receipt.get_mut(&receipt_leaf) {
                    list.retain(|c| c != &contestation_leaf);
                    if list.is_empty() {
                        self.active_contestations_by_receipt.remove(&receipt_leaf);
                    }
                }
                if let Some(target) = stored_cont.target {
                    if let Some(list) = self.active_contestations_by_target.get_mut(&target) {
                        list.retain(|(r, c)| !(r == &receipt_leaf && c == &contestation_leaf));
                        if list.is_empty() {
                            self.active_contestations_by_target.remove(&target);
                        }
                    }
                }
            }
            ResolutionOutcome::ContestationUpheld => {
                // Deliberately keep this contestation active in both indices.
            }
        }

        Ok(leaf_index)
    }

    /// Return the immutable `(leaf_index, canonical_bytes)` stored for a correction leaf.
    pub fn correction_evidence(&self, leaf_hash: &[u8; 32]) -> Option<(u64, &[u8])> {
        self.corrections
            .get(leaf_hash)
            .map(|s| (s.leaf_index, s.canonical_bytes.as_slice()))
    }

    /// Return the immutable `(leaf_index, canonical_bytes)` stored for a resolution leaf.
    pub fn resolution_evidence(&self, leaf_hash: &[u8; 32]) -> Option<(u64, &[u8])> {
        self.resolutions
            .get(leaf_hash)
            .map(|s| (s.leaf_index, s.canonical_bytes.as_slice()))
    }

    /// Check whether `intent` falls under an active contestation, either via
    /// authenticated causal dependency (`intent.context_refs`) or trusted
    /// server-side target scope (`intent.target`).
    pub fn active_contestation_for(
        &self,
        intent: &WorkIntent,
    ) -> Option<(String, String, &'static str)> {
        for ctx_ref in &intent.context_refs {
            if let Some(cont_leaf) = self
                .active_contestations_by_receipt
                .get(&ctx_ref.0)
                .and_then(|list| list.first())
            {
                return Some((
                    format!("blake3:{}", hex::encode(ctx_ref.0)),
                    format!("blake3:{}", hex::encode(cont_leaf)),
                    "dependent on actively contested receipt",
                ));
            }
        }
        if let Some((rec_leaf, cont_leaf)) = self
            .active_contestations_by_target
            .get(&intent.target)
            .and_then(|list| list.first())
        {
            return Some((
                format!("blake3:{}", hex::encode(rec_leaf)),
                format!("blake3:{}", hex::encode(cont_leaf)),
                "target has an actively contested receipt",
            ));
        }
        None
    }

    /// Return the immutable `(leaf_index, canonical_bytes)` stored for a receipt leaf.
    pub fn receipt_evidence(&self, leaf_hash: &[u8; 32]) -> Option<(u64, &[u8])> {
        self.receipts
            .get(leaf_hash)
            .map(|s| (s.leaf_index, s.canonical_bytes.as_slice()))
    }

    /// Return the immutable `(leaf_index, canonical_bytes)` stored for a contestation leaf.
    pub fn contestation_evidence(&self, leaf_hash: &[u8; 32]) -> Option<(u64, &[u8])> {
        self.contestations
            .get(leaf_hash)
            .map(|s| (s.leaf_index, s.canonical_bytes.as_slice()))
    }

    /// Anexa de forma idempotente um [`arkhe_core::evidence::EvidenceEnvelope`] como folha
    /// `MmrLeafKind::PhotonicEvidence` no log MMR V1/H5.
    pub fn append_evidence_envelope(
        &mut self,
        envelope: &arkhe_core::evidence::EvidenceEnvelope,
    ) -> Result<u64, OutboxError> {
        let leaf = *envelope.record_hash.as_bytes();
        let dedup_key = format!("evidence:{}", envelope.record_hash.to_hex());
        if let Some((leaf_index, existing)) = self.evidence_envelopes.get(&envelope.record_hash) {
            if existing != envelope {
                return Err(OutboxError::IntegrityViolation {
                    seq: 0,
                    reason: format!(
                        "envelope divergente para record_hash {}",
                        envelope.record_hash
                    ),
                });
            }
            return Ok(*leaf_index);
        }
        let leaf_index =
            self.append_idempotent(dedup_key, MmrLeafKind::PhotonicEvidence, leaf, 0)?;
        self.evidence_envelopes
            .insert(envelope.record_hash, (leaf_index, envelope.clone()));
        Ok(leaf_index)
    }

    /// Recupera o `(leaf_index, &EvidenceEnvelope)` ancorado no log MMR V1/H5.
    pub fn evidence_envelope(
        &self,
        record_hash: Digest32,
    ) -> Option<(u64, &arkhe_core::evidence::EvidenceEnvelope)> {
        self.evidence_envelopes
            .get(&record_hash)
            .map(|(idx, env)| (*idx, env))
    }

    pub fn root(&self) -> Result<[u8; 32], String> {
        self.frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e}"))
    }

    pub fn leaf_count(&self) -> u64 {
        self.frontier.count
    }

    /// Project an activation outbox record into the MMR as a 32-byte leaf.
    pub fn project_outbox_record(&mut self, rec: &OutboxRecord) -> Result<u64, OutboxError> {
        let digest = parse_blake3_digest(&rec.event_digest).ok_or_else(|| {
            OutboxError::IntegrityViolation {
                seq: rec.event_seq,
                reason: format!("malformed activation event digest {}", rec.event_digest),
            }
        })?;
        self.append_idempotent(
            format!("activation:{}", rec.event_seq),
            MmrLeafKind::ActivationEvent,
            digest,
            rec.event_seq,
        )
    }

    pub fn leaf_index_for_record(&self, record: &[u8; 32]) -> Option<u64> {
        self.entries
            .iter()
            .find(|e| &e.record == record)
            .map(|e| e.leaf_index)
    }

    pub fn entries(&self) -> &[MmrEntry] {
        &self.entries
    }

    pub fn count_kind(&self, kind: MmrLeafKind) -> usize {
        self.entries.iter().filter(|e| e.kind == kind).count()
    }

    pub fn prove(&self, leaf_index: u64) -> Result<Proof, String> {
        let records: Vec<[u8; 32]> = self.entries.iter().map(|e| e.record).collect();
        let idx = usize::try_from(leaf_index).map_err(|_| "leaf_index overflow".to_string())?;
        mmr::prove(&records, idx).map_err(|e| format!("mmr prove failed: {e}"))
    }

    pub fn sign_checkpoint(
        &self,
        issued_at: i64,
        signer_key_id: impl Into<String>,
        signer: &SigningKey,
    ) -> Result<MmrCheckpoint, String> {
        let root = self
            .frontier
            .root()
            .map_err(|e| format!("mmr root failed: {e}"))?;
        Ok(MmrCheckpoint::sign(
            self.frontier.count,
            root,
            issued_at,
            signer_key_id,
            signer,
        ))
    }
}

/// Result returned by [`execute_governed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernedOutcome {
    pub receipt: ExecutionReceipt,
    pub receipt_leaf_index: u64,
    pub activation_leaf_index: Option<u64>,
    pub output: Option<Vec<u8>>,
}

/// Normal kernel entry point for governed action execution.
///
/// 1. Projects any pending activation outbox events idempotently into `mmr`.
/// 2. Loads the active [`SignedPolicyBundle`] and candidate bytes directly from
///    [`SqliteActivationStore`] (never trusting unpersisted in-memory state).
/// 3. Re-verifies signature, trust store, rollback floor, and validity window
///    at `now`, plus recomputes `candidate_digest(candidate_bytes)`.
/// 4. Evaluates the loaded policy through [`ContainmentGate::authorize`].
/// 5. On `Allow`, executes `execute_effect`, captures observed output bytes,
///    signs an `Executed` receipt, and appends it to `mmr`.
/// 6. On any refusal, never invokes `execute_effect`, signs a `Rejected`
///    receipt, and appends it to `mmr` so audits distinguish refused actions
///    from unsubmitted ones.
#[allow(clippy::too_many_arguments)]
pub fn execute_governed<F>(
    store: &mut SqliteActivationStore,
    mmr: &mut MmrLog,
    policy_id: &str,
    intent: &WorkIntent,
    action_input: &[u8],
    policy_trust: &TrustStore,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
    now: i64,
    execute_effect: F,
) -> Result<GovernedOutcome, String>
where
    F: FnOnce(&WorkIntent, &[u8]) -> Result<Vec<u8>, String>,
{
    execute_governed_with_review(
        store,
        mmr,
        policy_id,
        intent,
        action_input,
        None,
        policy_trust,
        &TrustStore::new(),
        receipt_key_id,
        receipt_signer,
        now,
        execute_effect,
    )
}

/// Phase 1 state returned by [`prepare_governed_execution_with_review`] once policy verification,
/// containment gate authorization, active contestation checks, and single-use review approval
/// consumption have all succeeded. Callers can release store/MMR locks while executing the
/// external capability effect, then pass this token and the observed output into
/// [`finalize_governed_execution`].
#[derive(Debug, Clone)]
pub struct PreparedGovernedExecution {
    pub policy_id: String,
    pub policy_version: Option<u64>,
    pub policy_bundle_digest: Option<String>,
    pub active_candidate_digest: Option<String>,
    pub activation_event_digest: Option<String>,
    pub activation_leaf_index: Option<u64>,
    pub intent_digest: String,
    pub action_input_digest: String,
    pub intent_target: Digest32,
    pub authorization_ref: String,
    pub approved_id: Option<String>,
    pub now: i64,
}

/// Result of Phase 1 (`prepare_governed_execution_with_review`).
#[derive(Debug, Clone)]
pub enum GovernedPreparationOutcome {
    /// Execution terminated before capability dispatch (Rejected, ReviewRequired, or
    /// ContestedBlocked) and its receipt has already been signed and appended to the MMR.
    EarlyOutcome(GovernedOutcome),
    /// All governance gates passed and any single-use review approval has been consumed.
    /// The caller should now execute the capability effect outside of any SQLite/MMR lock
    /// and then invoke [`finalize_governed_execution`].
    ReadyToExecute(PreparedGovernedExecution),
}

/// Phase 1 of governed action execution: reconciles the outbox, verifies the active policy
/// bundle and candidate digest, evaluates `ContainmentGate`, checks active contestations,
/// and consumes any mandatory single-use [`ReviewApproval`].
///
/// If any check denies or routes to review, the refusal/review receipt is signed and
/// appended to `mmr` and returned as [`GovernedPreparationOutcome::EarlyOutcome`].
/// Otherwise returns [`GovernedPreparationOutcome::ReadyToExecute`] so the caller can drop
/// SQLite/MMR locks before invoking outbound I/O.
#[allow(clippy::too_many_arguments)]
pub fn prepare_governed_execution_with_review(
    store: &mut SqliteActivationStore,
    mmr: &mut MmrLog,
    policy_id: &str,
    intent: &WorkIntent,
    action_input: &[u8],
    approval: Option<&ReviewApproval>,
    policy_trust: &TrustStore,
    reviewer_trust: &TrustStore,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
    now: i64,
) -> Result<GovernedPreparationOutcome, String> {
    store
        .reconcile_outbox(|rec| mmr.project_outbox_record(rec).map(|_| ()))
        .map_err(|e| format!("outbox reconciliation failed: {e:?}"))?;

    let intent_digest = format!("blake3:{}", intent.digest().to_hex());
    let action_input_digest = format!(
        "blake3:{}",
        Digest32::blake3(DOMAIN_ACTION_INPUT, action_input).to_hex()
    );
    let action_digest = compute_action_digest(&intent_digest, &action_input_digest);

    let loaded = match store.load_active_bundle(policy_id)? {
        Some(bundle) => bundle,
        None => {
            return record_rejection(
                mmr,
                policy_id,
                None,
                None,
                None,
                None,
                None,
                intent_digest,
                action_input_digest,
                "no active policy in store".into(),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }
    };

    let policy_version = Some(loaded.active.version);
    let policy_bundle_digest = Some(format!("blake3:{}", loaded.bundle.digest().to_hex()));
    let active_candidate_digest = Some(loaded.active.candidate_digest.clone());
    let activation_event_digest = Some(loaded.activation_event_digest.clone());
    let activation_leaf_index = parse_blake3_digest(&loaded.activation_event_digest)
        .and_then(|d| mmr.leaf_index_for_record(&d));

    // Re-verify persisted bundle against trust store and current clock `now`.
    let binding = match loaded.bundle.verify(
        policy_trust,
        loaded.active.version,
        SignaturePolicy::Required,
        now,
    ) {
        Ok(b) => b,
        Err(err) => {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                format!("active policy verification failed: {err:?}"),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }
    };

    // Recompute candidate digest from the loaded bytes before parsing or running.
    let recomputed = candidate_digest(&loaded.candidate_bytes);
    if recomputed != loaded.active.candidate_digest {
        return record_rejection(
            mmr,
            policy_id,
            policy_version,
            policy_bundle_digest,
            active_candidate_digest,
            activation_event_digest,
            activation_leaf_index,
            intent_digest,
            action_input_digest,
            format!(
                "loaded policy bytes digest mismatch: active={}, recomputed={recomputed}",
                loaded.active.candidate_digest
            ),
            now,
            receipt_key_id,
            receipt_signer,
        )
        .map(GovernedPreparationOutcome::EarlyOutcome);
    }

    let doc = match ActivePolicyDocument::from_bytes(&loaded.candidate_bytes) {
        Ok(d) => d,
        Err(reason) => {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                reason,
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }
    };

    // Pass through the real kernel ContainmentGate.
    let resolver = ActivePolicyResolver(doc);
    let review_required = resolver.review_routing_required(intent, &binding);
    let cap_expires = u64::try_from(now.max(intent.claimed_created_at))
        .unwrap_or(0)
        .saturating_add(1);
    let gate = ContainmentGate::with_capability_gate(
        resolver,
        arkhe_gate::Gate {
            capabilities: vec![crate::capability_for_intent(intent, &binding, cap_expires)],
        },
        crate::kill_switch_model::EStopState::Nominal,
    );
    let authorization_ref = match gate.authorize(intent, None, &binding) {
        AuthorizationDecision::Allow { authorization_ref } => {
            format!("blake3:{}", authorization_ref.to_hex())
        }
        AuthorizationDecision::Reject { reason } => {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                reason,
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }
    };

    // C2.0: Active contestation MUST block BEFORE consuming any single-use review
    // approval or executing any external effect.
    if let Some((contested_receipt_digest, contestation_digest, scope_reason)) =
        mmr.active_contestation_for(intent)
    {
        return record_outcome(
            mmr,
            policy_id,
            policy_version,
            policy_bundle_digest,
            active_candidate_digest,
            activation_event_digest,
            activation_leaf_index,
            intent_digest,
            action_input_digest,
            ReceiptOutcome::ContestedBlocked {
                contested_receipt_digest,
                contestation_digest,
                reason: format!("blocked by active contestation: {scope_reason}"),
            },
            MmrLeafKind::ExecutionReceiptContestedBlocked,
            now,
            receipt_key_id,
            receipt_signer,
        )
        .map(GovernedPreparationOutcome::EarlyOutcome);
    }

    // Enforce mandatory review routing when declared by the active policy.
    let approved_id = if review_required {
        let Some(appr) = approval else {
            return record_outcome(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                ReceiptOutcome::ReviewRequired {
                    action_digest,
                    policy_digest: loaded.active.candidate_digest.clone(),
                    activation_event_digest: loaded.activation_event_digest.clone(),
                    reason: format!(
                        "mandatory review required for intent {:?}",
                        intent.intent_type
                    ),
                },
                MmrLeafKind::ExecutionReceiptReviewRequired,
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        };

        if let Err(reason) = appr.verify(reviewer_trust, now) {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                reason,
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }

        if appr.action_digest != action_digest {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                "review approval action_digest mismatch".into(),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }

        if appr.policy_digest != loaded.active.candidate_digest {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                "review approval policy_digest mismatch".into(),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }

        if appr.activation_event_digest != loaded.activation_event_digest {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                "review approval activation_event_digest mismatch".into(),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }

        let newly_consumed = store.consume_review_approval(
            &appr.approval_id,
            &action_digest,
            &loaded.active.candidate_digest,
            &loaded.activation_event_digest,
            now,
        )?;
        if !newly_consumed {
            return record_rejection(
                mmr,
                policy_id,
                policy_version,
                policy_bundle_digest,
                active_candidate_digest,
                activation_event_digest,
                activation_leaf_index,
                intent_digest,
                action_input_digest,
                "review approval already consumed".into(),
                now,
                receipt_key_id,
                receipt_signer,
            )
            .map(GovernedPreparationOutcome::EarlyOutcome);
        }

        Some(appr.approval_id.clone())
    } else {
        None
    };

    Ok(GovernedPreparationOutcome::ReadyToExecute(
        PreparedGovernedExecution {
            policy_id: policy_id.into(),
            policy_version,
            policy_bundle_digest,
            active_candidate_digest,
            activation_event_digest,
            activation_leaf_index,
            intent_digest,
            action_input_digest,
            intent_target: intent.target,
            authorization_ref,
            approved_id,
            now,
        },
    ))
}

/// Phase 2 of governed action execution: digests the observed capability `output`, signs
/// the `ExecutionReceipt`, and appends it to `mmr`.
pub fn finalize_governed_execution(
    mmr: &mut MmrLog,
    prepared: PreparedGovernedExecution,
    output: Vec<u8>,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
) -> Result<GovernedOutcome, String> {
    let observed_output_digest = format!(
        "blake3:{}",
        Digest32::blake3(DOMAIN_ACTION_OUTPUT, &output).to_hex()
    );

    let mut receipt = ExecutionReceipt {
        schema: EXECUTION_RECEIPT_SCHEMA.into(),
        policy_id: prepared.policy_id,
        policy_version: prepared.policy_version,
        policy_bundle_digest: prepared.policy_bundle_digest,
        active_candidate_digest: prepared.active_candidate_digest,
        activation_event_digest: prepared.activation_event_digest,
        intent_digest: prepared.intent_digest,
        action_input_digest: prepared.action_input_digest,
        outcome: ReceiptOutcome::Executed {
            authorization_ref: prepared.authorization_ref,
            observed_output_digest,
            approval_id: prepared.approved_id,
        },
        executed_at: prepared.now,
        signer_key_id: receipt_key_id.into(),
        signature_hex: String::new(),
    };
    receipt.sign(receipt_signer);

    let receipt_leaf_index = mmr
        .append_receipt_with_target(
            &receipt,
            MmrLeafKind::ExecutionReceiptExecuted,
            Some(prepared.intent_target),
        )
        .map_err(|e| format!("append executed receipt to mmr: {e:?}"))?;

    Ok(GovernedOutcome {
        receipt,
        receipt_leaf_index,
        activation_leaf_index: prepared.activation_leaf_index,
        output: Some(output),
    })
}

/// Normal kernel entry point for governed action execution with mandatory
/// review routing and exact, single-use [`ReviewApproval`] verification.
///
/// Synchronous wrapper around [`prepare_governed_execution_with_review`] and
/// [`finalize_governed_execution`].
#[allow(clippy::too_many_arguments)]
pub fn execute_governed_with_review<F>(
    store: &mut SqliteActivationStore,
    mmr: &mut MmrLog,
    policy_id: &str,
    intent: &WorkIntent,
    action_input: &[u8],
    approval: Option<&ReviewApproval>,
    policy_trust: &TrustStore,
    reviewer_trust: &TrustStore,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
    now: i64,
    execute_effect: F,
) -> Result<GovernedOutcome, String>
where
    F: FnOnce(&WorkIntent, &[u8]) -> Result<Vec<u8>, String>,
{
    match prepare_governed_execution_with_review(
        store,
        mmr,
        policy_id,
        intent,
        action_input,
        approval,
        policy_trust,
        reviewer_trust,
        receipt_key_id,
        receipt_signer,
        now,
    )? {
        GovernedPreparationOutcome::EarlyOutcome(outcome) => Ok(outcome),
        GovernedPreparationOutcome::ReadyToExecute(prepared) => {
            let output = execute_effect(intent, action_input)?;
            finalize_governed_execution(mmr, prepared, output, receipt_key_id, receipt_signer)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_rejection(
    mmr: &mut MmrLog,
    policy_id: &str,
    policy_version: Option<u64>,
    policy_bundle_digest: Option<String>,
    active_candidate_digest: Option<String>,
    activation_event_digest: Option<String>,
    activation_leaf_index: Option<u64>,
    intent_digest: String,
    action_input_digest: String,
    reason: String,
    now: i64,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
) -> Result<GovernedOutcome, String> {
    record_outcome(
        mmr,
        policy_id,
        policy_version,
        policy_bundle_digest,
        active_candidate_digest,
        activation_event_digest,
        activation_leaf_index,
        intent_digest,
        action_input_digest,
        ReceiptOutcome::Rejected { reason },
        MmrLeafKind::ExecutionReceiptRejected,
        now,
        receipt_key_id,
        receipt_signer,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_outcome(
    mmr: &mut MmrLog,
    policy_id: &str,
    policy_version: Option<u64>,
    policy_bundle_digest: Option<String>,
    active_candidate_digest: Option<String>,
    activation_event_digest: Option<String>,
    activation_leaf_index: Option<u64>,
    intent_digest: String,
    action_input_digest: String,
    outcome: ReceiptOutcome,
    leaf_kind: MmrLeafKind,
    now: i64,
    receipt_key_id: &str,
    receipt_signer: &SigningKey,
) -> Result<GovernedOutcome, String> {
    let mut receipt = ExecutionReceipt {
        schema: EXECUTION_RECEIPT_SCHEMA.into(),
        policy_id: policy_id.into(),
        policy_version,
        policy_bundle_digest,
        active_candidate_digest,
        activation_event_digest,
        intent_digest,
        action_input_digest,
        outcome,
        executed_at: now,
        signer_key_id: receipt_key_id.into(),
        signature_hex: String::new(),
    };
    receipt.sign(receipt_signer);

    let receipt_leaf_index = mmr
        .append_receipt(&receipt, leaf_kind)
        .map_err(|e| format!("append receipt to mmr: {e:?}"))?;

    Ok(GovernedOutcome {
        receipt,
        receipt_leaf_index,
        activation_leaf_index,
        output: None,
    })
}
