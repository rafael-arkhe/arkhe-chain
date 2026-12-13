//! Background RISC Zero Groth16 inference attestation proving for `omninode`.

use arkhe_zkvm_prover::{
    EmbeddedZkvmProver, InferenceClaimInput, ProofOutput, ProverConfig, ProverError,
};
use tokio::task::JoinHandle;

/// Builds an embedded prover handle configured from environment variables.
pub fn prover_from_env() -> Result<EmbeddedZkvmProver, ProverError> {
    EmbeddedZkvmProver::new(ProverConfig::from_env()?)
}

/// Spawns a background Tokio task to prove an inference attestation claim (AFiR / TDX / ZKML).
pub fn spawn_inference_claim_proof_task(
    prover: EmbeddedZkvmProver,
    input: InferenceClaimInput,
) -> JoinHandle<Result<ProofOutput, ProverError>> {
    tokio::spawn(async move { prover.prove_inference_claim(input).await })
}
