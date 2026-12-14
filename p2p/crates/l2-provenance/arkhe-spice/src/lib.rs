extern crate arkhe_p2p_core as arkhe_core;

pub mod inference_chain;
pub mod tee;
pub mod zkml;

pub use inference_chain::{
    InferenceChain, InferenceChainError, InferenceInclusionProof, InferenceStepNode,
    MerkleProofStep, SiblingSide,
};
pub use tee::{
    derive_tdx_report_data, verify_tdx_quote_offline, AllowedTdxMeasurement, Digest48,
    EmbeddedDcapCollateral, OfflineTdxVerification, OfflineTeeVerificationError, TcbPolicy,
    TdxMeasurementAllowlist, TeeQuote, INTEL_TDX_VENDOR,
};
#[cfg(not(target_arch = "wasm32"))]
pub use tee::{
    evaluate_verification_policies, CollateralPolicy, TeeQuoteVerifier, TeeVerificationError,
    TeeVerifierBackend, TeeVerifierConfig, VerifiedTeeAttestation,
};
#[cfg(all(feature = "zkml-halo2", feature = "zkml-risc0"))]
pub use zkml::CompositeZkmlBackend;
#[cfg(feature = "zkml-halo2")]
pub use zkml::{
    compute_halo2_srs_digest, compute_halo2_vk_digest, halo2_public_inputs, Halo2KzgProofEnvelope,
    Halo2ZkmlBackend, PinnedHalo2VerifyingKey, HALO2_ENVELOPE_VERSION, MAX_HALO2_K,
    MAX_HALO2_PROOF_BYTES, MAX_HALO2_TRANSCRIPT_BYTES,
};
pub use zkml::{
    FailClosedZkmlBackend, ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier, HALO2_PROOF_SYSTEM,
    RISC0_PROOF_SYSTEM,
};
#[cfg(feature = "zkml-risc0")]
pub use zkml::{
    Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal, MAX_RISC0_JOURNAL_BYTES,
    MAX_RISC0_PROOF_BYTES, MAX_RISC0_SEAL_BYTES, RISC0_ENVELOPE_VERSION,
};
