//! Dedicated asynchronous RISC Zero `3.1.0` BN254 Groth16 prover service and typed client
//! for Arkhe P2P settlement, OpenCLAW BFT governance ratification, and inference attestation.
//!
//! All host proving and receipt verification builds enable `risc0-zkvm` with `disable-dev-mode`
//! so dev-mode/simulated receipts are unconditionally rejected.

pub mod client;
pub mod guest;
pub mod prover;
pub mod queue;
pub mod server;
pub mod types;

pub use client::{ProverClientError, ZkvmProverClient};
pub use guest::{
    groth16_selector, guest_image_id, guest_program_binary, pinned_guest_image_id,
    verify_groth16_artifact, ARKHE_ZKVM_GUEST_ELF, PINNED_ARKHE_ZKVM_IMAGE_ID_HEX,
};
#[cfg(feature = "local-prover")]
pub use prover::LocalGroth16Prover;
pub use prover::{BonsaiConfig, BonsaiProver, ProverBackend};
pub use queue::{BoundedProverQueue, ProverQueueConfig};
pub use server::{build_router, spawn_prover_server};
pub use types::{
    encode_guest_request_frame, BftQuorumInput, BftQuorumPublicValues, GuestBftVote,
    GuestProvenanceRoute, GuestQuorumCertificate, GuestRequest, GuestValidatorSet,
    InferenceClaimInput, InferencePublicValues, JobStatusResponse, ProofArtifact, ProverError,
    ProverJobState, SettlementBatchInput, SettlementPublicValues, SettlementVoucher,
    SubmitProofResponse, GROTH16_SEAL_BYTES, MAX_GUEST_INPUT_BYTES,
};
