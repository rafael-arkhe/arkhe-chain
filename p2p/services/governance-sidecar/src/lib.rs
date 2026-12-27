pub mod constitutional;
pub mod gate;
pub mod ipc;
pub mod lease;
pub mod ledger;
pub mod ledger_store;
pub mod policy;
pub mod promotion;
pub mod prover;
pub mod quorum;
pub mod receipt;

pub use constitutional::{
    ConstitutionalEnvelope, ConstitutionalUpdatePackage, ConstitutionalValidationEvidence,
    ConstitutionalVerifier, GuardrailPolicyDelta, MAX_EPOCH_WINDOW, MIN_CONSTITUTIONAL_QUORUM,
};
pub use gate::{
    evaluate_teleological_constraints, GateAction, GateDecision, InterruptAuthority,
    InterruptSignal, L4GovernanceGate, MetacognitiveProfile, TeleologicalVerdict,
    VerificationOutcome,
};
pub use ipc::{
    dispatch_request, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
    DEFAULT_IPC_CLIENT_TIMEOUT, MAX_IPC_FRAME_BYTES, MAX_WEIGHT_PAYLOAD_BYTES,
};
pub use lease::{
    verify_ed25519_hex, verifying_key_from_hex, GateDecisionLease, HumanQuorumCertificate,
    HumanQuorumSignature, LeaseError, SidecarVerifier, GATE_LEASE_DOMAIN, HUMAN_QUORUM_CERT_DOMAIN,
    HUMAN_QUORUM_SIG_DOMAIN,
};
pub use ledger::{
    canonical_payload_hash_nfc, AuditEventType, AuditLedger, AuditLedgerEntry, AuditLedgerStore,
    CheckpointDigest, LedgerError, LedgerHeadSnapshot, LedgerHealthSnapshot,
    DEFAULT_CHECKPOINT_INTERVAL,
};
pub use ledger_store::SqliteWalAuditLedgerStore;
pub use policy::AuthorityPolicyManifest;
pub use promotion::{
    compute_weights_hash, PromotionRequest, ReferenceProbePayload, TensorData, WeightChunkStore,
    WeightChunkStoreLimits, WeightPayload, DEFAULT_MAX_BYTES_PER_UPLOAD,
    DEFAULT_MAX_CHUNKS_PER_UPLOAD, DEFAULT_MAX_CONCURRENT_WEIGHT_UPLOADS,
    DEFAULT_MAX_TOTAL_UPLOAD_BYTES, DEFAULT_WEIGHT_UPLOAD_TTL, REJECTED_NON_PREDATORY_VIOLATION,
    REJECTED_PHI_C_INCONCLUSIVE, REJECTED_PHI_C_OUT_OF_BAND,
};
pub use prover::BftQuorumProofDispatcher;
pub use quorum::{
    current_unix_timestamp, GovernanceConfig, GovernanceEngine, GovernanceError,
    ProposalEvaluationResult, ProposalRecord, WeightGateEvaluationResult, WeightGateStateSnapshot,
    DEFAULT_WEIGHT_GATE_ID,
};
pub use receipt::{
    ConstitutionalEnvelopeSummary, EvaluationReceipt, EvaluatorKeyRegistry,
    GuardrailPolicyDeltaSummary, ReceiptError, StepMetricsSummary, RECEIPT_SCHEMA_VERSION,
};
