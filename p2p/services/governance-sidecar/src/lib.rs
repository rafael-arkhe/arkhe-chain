pub mod gate;
pub mod ipc;
pub mod lease;
pub mod ledger;
pub mod quorum;

pub use arkhe_metacognition::{
    compute_weights_hash, GateDecision as WeightGateDecision,
    GateLedgerEntry as WeightGateLedgerEntry, GatePolicy as WeightGatePolicy,
    GateProposal as WeightGateProposal, MetacognitiveGate as WeightMetacognitiveGate,
    WeightPayload, WeightTensor,
};
pub use gate::{
    evaluate_teleological_constraints, GateAction, GateDecision, InterruptAuthority,
    InterruptSignal, L4GovernanceGate, MetacognitiveProfile, TeleologicalVerdict,
    VerificationOutcome,
};
pub use ipc::{
    dispatch_request, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer,
    MAX_IPC_FRAME_BYTES, MAX_WEIGHT_PAYLOAD_BYTES,
};
pub use lease::{
    verify_ed25519_hex, verifying_key_from_hex, GateDecisionLease, HumanQuorumCertificate,
    HumanQuorumSignature, LeaseError, SidecarVerifier, GATE_LEASE_DOMAIN, HUMAN_QUORUM_CERT_DOMAIN,
    HUMAN_QUORUM_SIG_DOMAIN,
};
pub use ledger::{AuditEventType, AuditLedger, AuditLedgerEntry, LedgerError};
pub use quorum::{
    current_unix_timestamp, GovernanceConfig, GovernanceEngine, GovernanceError,
    ProposalEvaluationResult, ProposalRecord, WeightGateEvaluationResult, WeightGateStateSnapshot,
    DEFAULT_WEIGHT_GATE_ID,
};
