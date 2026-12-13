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
#[cfg(all(
    feature = "zkml-halo2-ipa",
    feature = "zkml-risc0",
    not(target_arch = "wasm32")
))]
pub use zkml::CompositeZkmlBackend;
#[cfg(feature = "zkml-halo2-ipa")]
pub use zkml::{
    commit_quantized_input, commit_quantized_model, commit_quantized_output,
    evaluate_quantized_mlp, Halo2IpaZkmlBackend, Halo2IpaZkmlProver, QuantizedMlpWeights,
    QuantizedModelArchitecture, VerifiedQuantizedInferenceProof, QUANTIZED_MLP_HIDDEN_DIM,
    QUANTIZED_MLP_INPUT_DIM, QUANTIZED_MLP_OUTPUT_DIM,
};
pub use zkml::{
    FailClosedZkmlBackend, ZkmlBackend, ZkmlError, ZkmlProof, ZkmlVerifier, HALO2_IPA_PROOF_SYSTEM,
    LEGACY_HALO2_KZG_PROOF_SYSTEM, RISC0_PROOF_SYSTEM,
};
#[cfg(all(feature = "zkml-risc0", not(target_arch = "wasm32")))]
pub use zkml::{Risc0ProofEnvelope, Risc0ZkmlBackend, Risc0ZkmlJournal};
